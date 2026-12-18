#!/usr/local/bin/perl
#
# suricata2cuckoo.pl — daemon that watches Suricata filestore and submits
# new files to CAPE Sandbox (CAPEv2, default) or Cuckoo 2.x via REST API.
#
# This file is vendored by the OPNsense Suricata2Cape plugin.
#

use strict;
use warnings;
use Cwd qw(abs_path);
use File::Basename qw(dirname);
use Sys::Syslog;
use LWP::UserAgent;
use HTTP::Request::Common qw(POST);
use XML::XPath;
use Getopt::Long;
use File::Temp ();
use JSON::PP ();

my $HAS_KQUEUE = 0;
my $EVFILT_VNODE = 4; # FreeBSD
my $NOTE_WRITE = 2;
my $EV_ADD = 0x1;
my $EV_CLEAR = 0x20;
eval {
 require IO::KQueue;
 IO::KQueue->import();
 $HAS_KQUEUE = 1;
 $EVFILT_VNODE = IO::KQueue::EVFILT_VNODE() if defined &IO::KQueue::EVFILT_VNODE;
 $NOTE_WRITE = IO::KQueue::NOTE_WRITE() if defined &IO::KQueue::NOTE_WRITE;
 $EV_ADD = IO::KQueue::EV_ADD() if defined &IO::KQueue::EV_ADD;
 $EV_CLEAR = IO::KQueue::EV_CLEAR() if defined &IO::KQueue::EV_CLEAR;
};
eval { require File::LibMagic; };
my $HAS_LIBMAGIC = !$@;

my $CONFIG_FILE = dirname(abs_path($0)) . "/suricata2cuckoo.conf";
my $FilestorePath = "/var/log/suricata/filestore";
my $WatchMethod = "kqueue"; # kqueue | polling
my $PollInterval = 5;
my $SettleTime = 2;
my $ApiFlavor = "cape"; # cape | cuckoo
my $CuckooApiUrl = "http://127.0.0.1:8000/apiv2";
my $CuckooApiToken = "";
my $CuckooVM = "";
my $TaskRoute = "inetsim"; # empty = let the sandbox use its own default route
my $TaskOptions = "";
my $SyslogFacility = "daemon";
my $SyslogProgram = "suricata2cuckoo";
my $EventLogFile = "/var/log/suricata2cuckoo-events.log";

my %Submitted;
my %Pending;
my $SkipInitialFiles = 1;

# XML::XPath returns objects (XML::XPath::Literal); HTTP::Request::Common needs plain strings.
sub cfgval {
 my ($xml, $path) = @_;
 my $v = $xml->findvalue($path);
 return defined $v ? "$v" : undef;
}

sub read_config {
 my $path = shift;
 return 0 unless $path && -r $path;
 my $xml = XML::XPath->new(filename => $path);
 my $v;

 $v = cfgval($xml, '/cuckoomx/filestore/path');
 $FilestorePath = $v if defined $v && $v ne "";

 $v = cfgval($xml, '/cuckoomx/filestore/watch-method');
 $WatchMethod = lc($v) if defined $v && $v ne "";

 $v = cfgval($xml, '/cuckoomx/filestore/poll-interval');
 $PollInterval = int($v) if defined $v && $v ne "" && $v =~ /^\d+$/;
 $PollInterval = 5 if $PollInterval < 1;

 $v = cfgval($xml, '/cuckoomx/filestore/file-settle-time');
 $SettleTime = int($v) if defined $v && $v ne "" && $v =~ /^\d+$/;
 $SettleTime = 1 if $SettleTime < 0;

 $v = cfgval($xml, '/cuckoomx/cuckoo/api-url');
 $CuckooApiUrl = $v if defined $v && $v ne "";

 $v = cfgval($xml, '/cuckoomx/cuckoo/api-token');
 $CuckooApiToken = $v if defined $v;

 $v = cfgval($xml, '/cuckoomx/cuckoo/guest');
 $CuckooVM = $v if defined $v;
 $CuckooVM =~ s/^\s+|\s+$//g;

 $v = cfgval($xml, '/cuckoomx/cuckoo/api-flavor');
 $ApiFlavor = lc($v) if defined $v && $v =~ /^\s*(cape|cuckoo)\s*$/i;
 $ApiFlavor =~ s/\s+//g;

 $v = cfgval($xml, '/cuckoomx/cuckoo/route');
 $TaskRoute = $v if defined $v;
 $TaskRoute =~ s/^\s+|\s+$//g;

 $v = cfgval($xml, '/cuckoomx/cuckoo/options');
 $TaskOptions = $v if defined $v;
 $TaskOptions =~ s/^\s+|\s+$//g;

 $v = cfgval($xml, '/cuckoomx/logging/syslogfacility');
 $SyslogFacility = $v if defined $v && $v ne "";

 return 1;
}

sub logmsg {
 my $msg = shift or return;
 openlog($SyslogProgram, 'pid', $SyslogFacility);
 # notice: many syslog-ng setups route daemon.notice like other system events; info can miss UI "General".
 syslog('notice', '%s', $msg);
 closelog();
 # OPNsense "System → Log Files → General" does not always include every local syslog destination;
 # mirror here so operators can tail/grep without hunting syslog-ng targets.
 if (open my $fh, '>>', $EventLogFile) {
  my ($sec, $min, $hour, $mday, $mon, $year) = localtime;
  my $ts = sprintf('%04d-%02d-%02d %02d:%02d:%02d', $year + 1900, $mon + 1, $mday, $hour, $min, $sec);
  print {$fh} "$ts $msg\n";
  close $fh;
 }
}

# Returns (package, file_name_for_upload).
# The Suricata filestore names files by hash, so the extension is lost.
# For CAPE an empty package means "auto-detect" (it inspects the file type itself),
# which is the safe choice for anything we do not recognise.
# For legacy Cuckoo 2.x the old behaviour is kept (unknown => exe).
sub detect_package {
 my $path = shift || return ("", "sample.bin");
 my $unknown_pkg = ($ApiFlavor eq "cuckoo") ? "exe" : "";
 my $unknown_name = ($ApiFlavor eq "cuckoo") ? "sample.exe" : "sample.bin";
 return ($unknown_pkg, $unknown_name) unless $HAS_LIBMAGIC;
 my $flm = File::LibMagic->new();
 my $desc = $flm->describe_filename($path) || "";
 if ($desc =~ /Microsoft [Office ]*PowerPoint/i) { return ("ppt", "sample.ppt"); }
 if ($desc =~ /Microsoft [Office ]*Excel/i) { return ("xls", "sample.xls"); }
 if ($desc =~ /Microsoft [Office ]*Word/i ||
     $desc =~ /Composite Document File V\d Document/i ||
     $desc =~ /Rich Text Format/i) { return ("doc", "sample.doc"); }
 if ($desc =~ /PDF Document/i) { return ("pdf", "sample.pdf"); }
 # CAPE: no forced browser package (the guest may have no Firefox); CAPE picks one itself.
 if ($desc =~ /HTML document/i) { return (($ApiFlavor eq "cuckoo") ? "firefox" : "", "sample.html"); }
 if ($desc =~ /PE32.*\(DLL\)|PE32\+.*\(DLL\)/i) { return ("dll", "sample.dll"); }
 if ($desc =~ /PE32|MS-DOS executable/i) { return ("exe", "sample.exe"); }
 if ($desc =~ /PHP script/i) {
  # CAPE has no "php" analysis package; Cuckoo 2.x had one.
  return (($ApiFlavor eq "cuckoo") ? "php" : "", "sample.php");
 }
 return ($unknown_pkg, $unknown_name);
}

sub build_task_url {
 my $url = $CuckooApiUrl;
 $url =~ s/\/+$//;
 # CAPE (Django) expects a trailing slash; a redirect would drop the POST body.
 return $url . (($ApiFlavor eq "cuckoo") ? "/tasks/create/file" : "/tasks/create/file/");
}

# CAPE takes timeout, enforce_timeout and priority as task fields, not inside "options".
# Move them out of the options string so "timeout=120,enforce_timeout=1" works as expected.
sub split_task_options {
 my $raw = shift // "";
 my (@rest, @fields);
 for my $kv (split /\s*,\s*/, $raw) {
  next if $kv eq "";
  if ($ApiFlavor ne "cuckoo" && $kv =~ /^(timeout|enforce_timeout|priority)\s*=\s*(\S+)$/i) {
   push @fields, (lc($1) => $2);
  } else {
   push @rest, $kv;
  }
 }
 return (join(",", @rest), @fields);
}

# Returns 1 = accepted, 0 = rejected for good (do not resend), -1 = temporary failure (retry later).
sub submit_file {
 my $file = shift || return 0;
 return 0 unless -f $file && -r $file;

 my ($package, $submit_name) = detect_package($file);
 my $ua = LWP::UserAgent->new(timeout => 120);
 my $url = build_task_url();

 logmsg("Submitting $file as $submit_name (package=" . ($package ne "" ? $package : "auto") .
        ", route=" . ($TaskRoute ne "" ? $TaskRoute : "sandbox-default") . ", flavor=$ApiFlavor) to $url");

 # Unique temp dir per submission (no clashes between files, always cleaned up).
 my $tmp_root = $ENV{TMPDIR} || $ENV{TMP} || '/tmp';
 # newdir() removes the directory when $tmp goes out of scope (also on early return).
 my $tmp = File::Temp->newdir("s2c-XXXXXX", DIR => $tmp_root);
 my $tmp_dir = $tmp->dirname;
 my $tmp_file_path = "$tmp_dir/$submit_name";

 {
  open my $src_fh, '<', $file or do { logmsg("Cannot open source file $file: $!"); return 0; };
  open my $dst_fh, '>', $tmp_file_path or do { logmsg("Cannot create temp file $tmp_file_path: $!"); close($src_fh); return -1; };
  binmode($src_fh);
  binmode($dst_fh);
  my $buffer;
  while (read($src_fh, $buffer, 8192)) { print $dst_fh $buffer; }
  close($src_fh);
  close($dst_fh);
 }

 unless (-f $tmp_file_path && -r $tmp_file_path) {
  logmsg("Temporary file $tmp_file_path does not exist or is not readable");
  return -1;
 }

 my ($opts, @task_fields) = split_task_options($TaskOptions);
 my @form = ( file => [ "$tmp_file_path" ] );
 push @form, (package => $package) if $package ne "";
 push @form, (machine => $CuckooVM) if $CuckooVM ne "";
 push @form, (route => $TaskRoute) if $TaskRoute ne "";
 push @form, (options => $opts) if $opts ne "";
 push @form, @task_fields;

 my $req = POST $url, Content_Type => 'form-data', Content => \@form;
 if ($CuckooApiToken ne "") {
  # CAPE: "Authorization: Token <key>"; legacy Cuckoo 2.x API: "Bearer <token>".
  my $scheme = ($ApiFlavor eq "cuckoo") ? "Bearer" : "Token";
  $req->header('Authorization' => "$scheme $CuckooApiToken");
 }

 my $res = $ua->request($req);

 if (!$res->is_success) {
  my $err = $res->status_line;
  $err .= " (check api-token; for CAPE token_auth_enabled must be yes in api.conf)" if $res->code == 401 || $res->code == 403;
  $err .= " (check api-url; CAPE expects http://HOST:8000/apiv2)" if $res->code == 404;
  $err .= " (redirect: check api-url scheme/host, POST must not be redirected)" if $res->code =~ /^30\d$/;
  # Sandbox down or rebooting (LWP reports connection errors as 500), overloaded or throttled: retry later.
  my $temporary = ($res->code >= 500 || $res->code == 408 || $res->code == 429) ? 1 : 0;
  logmsg("Sandbox API failed for $file: $err" . ($temporary ? " (will retry)" : ""));
  if ($res->content) { logmsg("API body: " . substr($res->decoded_content, 0, 500)); }
  return $temporary ? -1 : 0;
 }

 # CAPE can answer HTTP 200 with {"error": true, "error_value": "..."}.
 my $body = $res->decoded_content;
 my $data = eval { JSON::PP->new->decode($body) };
 if (ref($data) eq 'HASH' && $data->{error} && !(ref($data->{error}) eq 'ARRAY' && !@{$data->{error}})) {
  my $why = $data->{error_value} || $body;
  $why = JSON::PP->new->canonical->encode($why) if ref($why);
  logmsg("Sandbox API rejected $file: $why");
  return 0;
 }
 logmsg("Sandbox API OK for $file: $body");
 return 1;
}

sub list_filestore_files {
 my $base = shift || return ();
 my @out;
 for my $hex (0x00 .. 0xff) {
  my $sub = sprintf "%02x", $hex;
  my $dir = $base . "/" . $sub;
  next unless -d $dir;
  if (opendir my $dh, $dir) {
   while (defined(my $e = readdir $dh)) {
    next if $e eq "." || $e eq "..";
    my $full = $dir . "/" . $e;
    push @out, $full if -f $full;
   }
   closedir $dh;
  }
 }
 return @out;
}

my %Retry; # path => [attempts, next_try_time]
my $MaxAttempts = 30; # backoff 30s doubling up to 15 min: roughly 6 hours of retries

sub process_new_file {
 my ($path, $now) = @_;
 return if $Submitted{$path};
 if (my $r = $Retry{$path}) {
  return if $now < $r->[1];
 } elsif (!$Pending{$path}) {
  $Pending{$path} = $now; return;
 } elsif (($now - $Pending{$path}) < $SettleTime) {
  return;
 }
 delete $Pending{$path};
 my $rc = submit_file($path);
 if ($rc < 0) {
  my $attempts = ($Retry{$path} ? $Retry{$path}[0] : 0) + 1;
  if ($attempts < $MaxAttempts) {
   my $delay = 30 * 2 ** ($attempts - 1);
   $delay = 900 if $delay > 900;
   $Retry{$path} = [$attempts, $now + $delay];
   return;
  }
  logmsg("Giving up on $path after $attempts attempts");
 }
 delete $Retry{$path};
 $Submitted{$path} = 1;
}

sub scan_and_submit {
 my $now = time();
 my @files = list_filestore_files($FilestorePath);
 if ($SkipInitialFiles && !keys %Submitted && !keys %Pending) {
  for my $path (@files) { $Submitted{$path} = 1; }
  $SkipInitialFiles = 0;
  return;
 }
 for my $path (@files) { process_new_file($path, $now); }
 for my $path (keys %Pending) { delete $Pending{$path} unless -f $path; }
 for my $path (keys %Retry) { delete $Retry{$path} unless -f $path; }
}

sub run_kqueue {
 if (!$HAS_KQUEUE) {
  logmsg("IO::KQueue not available, falling back to polling.");
  return run_polling();
 }

 my @dirs;
 for my $hex (0x00 .. 0xff) {
  my $sub = sprintf "%02x", $hex;
  my $dir = $FilestorePath . "/" . $sub;
  push @dirs, $dir if -d $dir;
 }
 if (!@dirs) { logmsg("No filestore subdirs under $FilestorePath, using polling."); return run_polling(); }

 my $kq = IO::KQueue->new() or do { logmsg("kqueue failed: $!"); return run_polling(); };
 my %fd_to_dir;
 my @dir_handles;
 for my $dir (@dirs) {
  open my $fh, "<", $dir or next;
  my $fd = fileno($fh);
  $kq->EV_SET($fd, $EVFILT_VNODE, $EV_ADD | $EV_CLEAR, $NOTE_WRITE, 0, $fh);
  $fd_to_dir{$fd} = $dir;
  push @dir_handles, $fh;
 }

 logmsg("Watching " . scalar(keys %fd_to_dir) . " filestore dirs with kqueue");
 while (1) {
  my $timeout_ms = 1000;
  my @events = $kq->kevent($timeout_ms);
  if (@events) { scan_and_submit(); } else { scan_and_submit(); }
 }
}

sub run_polling {
 logmsg("Watching filestore with polling every ${PollInterval}s");
 while (1) { scan_and_submit(); sleep $PollInterval; }
}

sub daemonize {
 my $pid = fork();
 die "fork: $!" if !defined $pid;
 exit 0 if $pid;
 POSIX::setsid() or die "setsid: $!";
 chdir "/" or die "chdir: $!";
 open STDIN, "<", "/dev/null" or die "reopen STDIN: $!";
 open STDOUT, ">>", "/dev/null" or die "reopen STDOUT: $!";
 open STDERR, ">>", "/dev/null" or die "reopen STDERR: $!";
}

sub main {
 my $no_fork = 0;
 GetOptions("config|c=s" => \$CONFIG_FILE, "no-fork" => \$no_fork) or exit 1;
 if (!read_config($CONFIG_FILE)) { warn "Cannot read config: $CONFIG_FILE\n"; exit 1; }
 if (!-d $FilestorePath) { warn "Filestore path not found: $FilestorePath\n"; exit 1; }
 daemonize() unless $no_fork;
 logmsg("Starting suricata2cuckoo daemon (filestore=$FilestorePath, method=$WatchMethod)");
 if ($WatchMethod eq "kqueue") { run_kqueue(); } else { run_polling(); }
}

eval { require POSIX; POSIX->import(qw(setsid)); };
if ($@) { *daemonize = sub { logmsg("POSIX not available, running in foreground"); }; }

main();

