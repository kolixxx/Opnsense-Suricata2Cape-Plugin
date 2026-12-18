{#
Suricata2Cape plugin UI
#}

<script>
$(document).ready(function() {
  function prettyJson(obj) {
    try { return JSON.stringify(obj, null, 2); } catch (e) { return String(obj); }
  }

  function initWatchMethodPopover() {
    var $f = $('input[id="suricata2cuckoo.general.WatchMethod"]');
    if ($f.length === 0) {
      return;
    }
    try {
      $f.popover('destroy');
    } catch (e) { /* ignore */ }
    var body =
      '<p style="margin:0 0 .5em 0; max-width:300px;">The filestore watcher supports <strong>two</strong> method names (see <code>suricata2cuckoo.pl</code>).</p>' +
      '<ul style="margin:0; padding-left:1.2em; max-width:300px; text-align:left; font-size:12px;">' +
      '<li><code>polling</code> — works everywhere (default).</li>' +
      '<li><code>kqueue</code> — BSD kqueue; needs Perl <code>IO::KQueue</code> (falls back to polling if unavailable).</li>' +
      '<li>Case does not matter: <code>KQUEUE</code> is fine; the daemon uses <code>lc()</code>.</li>' +
      '<li>Any other text is treated as <strong>polling</strong>.</li>' +
      '</ul>';
    $f.popover({
      container: 'body',
      placement: 'right',
      trigger: 'focus',
      html: true,
      title: 'Watch method',
      content: body
    });
  }

  function initCuckooApiTokenReveal() {
    var $inp = $('input[id="suricata2cuckoo.general.CuckooApiToken"]');
    if ($inp.length === 0) {
      return;
    }
    $('#cuckooApiTokenToggle').remove();
    var $btn = $(
      '<button type="button" class="btn btn-default btn-xs" id="cuckooApiTokenToggle" ' +
        'title="Show or hide API token" style="margin-left:6px;vertical-align:middle">' +
        '<i class="fa fa-eye"></i></button>'
    );
    $inp.after($btn);
    $btn.on('click', function (e) {
      e.preventDefault();
      var isPwd = $inp.attr('type') === 'password';
      $inp.attr('type', isPwd ? 'text' : 'password');
      $btn.find('i').toggleClass('fa-eye', !isPwd).toggleClass('fa-eye-slash', isPwd);
      $btn.attr('title', isPwd ? 'Hide API token' : 'Show API token');
    });
  }

  function initProtocolsPopover() {
    var $f = $('input[id="suricata2cuckoo.general.Protocols"]');
    if ($f.length === 0) {
      return;
    }
    try {
      $f.popover('destroy');
    } catch (e) { /* ignore */ }
    var body =
      '<p style="margin:0 0 .5em 0; max-width:300px;">Suricata <strong>protocol</strong> keywords for generated file-extract rules. Use <strong>comma</strong> or <strong>space</strong> between entries.</p>' +
      '<ul style="margin:0; padding-left:1.2em; max-width:300px; text-align:left; font-size:12px;">' +
      '<li>Examples: <code>http</code>, <code>smtp</code>, <code>ftp</code>, <code>smb</code></li>' +
      '<li><code>HTTP</code> and <code>http</code> are equivalent; <strong>Apply</strong> stores lowercase.</li>' +
      '<li>Extra spaces are ignored.</li>' +
      '</ul>';
    $f.popover({
      container: 'body',
      placement: 'right',
      trigger: 'focus',
      html: true,
      title: 'Protocols',
      content: body
    });
  }

  mapDataToFormUI({'frm_GeneralSettings':"/api/suricata2cuckoo/settings/get"}).done(function() {
    initProtocolsPopover();
    initWatchMethodPopover();
    initCuckooApiTokenReveal();
    ajaxCall(url="/api/suricata2cuckoo/service/status", sendData={}, callback=function(data,status) {
      if (data && data.status !== undefined) {
        $("#svcStatus").text(data.status);
      }
    });
  });

  $("#saveAct").click(function(){
    saveFormToEndpoint("/api/suricata2cuckoo/settings/set",'frm_GeneralSettings', function(){
      $("#saveNotice").removeClass("hidden");
    });
  });

  $("#applyAct").click(function(){
    $("#applyResult").addClass("hidden");
    $("#applyResultBody").text("");
    $("#applyAct").prop("disabled", true).text("Applying…");
    saveFormToEndpoint("/api/suricata2cuckoo/settings/set",'frm_GeneralSettings', function(){
      ajaxCall(url="/api/suricata2cuckoo/service/apply", sendData={}, callback=function(data,status) {
        $("#applyResult").removeClass("hidden");
        $("#applyResultBody").text(prettyJson(data));
        $("#applyAct").prop("disabled", false).text("Apply");
        ajaxCall(url="/api/suricata2cuckoo/service/status", sendData={}, callback=function(d,s) {
          if (d && d.status !== undefined) {
            $("#svcStatus").text(d.status);
          }
        });
      });
    });
  });

  $("#restartAct").click(function(){
    ajaxCall(url="/api/suricata2cuckoo/service/restart", sendData={}, callback=function(data,status) {
      $("#applyResult").removeClass("hidden");
      $("#applyResultBody").text(prettyJson(data));
      ajaxCall(url="/api/suricata2cuckoo/service/status", sendData={}, callback=function(d,s) {
        if (d && d.status !== undefined) {
          $("#svcStatus").text(d.status);
        }
      });
    });
  });
});
</script>

<div class="alert alert-warning" style="margin-bottom:12px;">
  <strong>{{ lang._('Required manual step in IDS') }}</strong>
  <p style="margin:8px 0 0 0;">
    {{ lang._('Open Services → Intrusion Detection → Administration. In the Logging section, enable «Enable eve syslog output» and «Enable eve HTTP logging», then press Apply on that IDS page. This plugin does not change those two options; without them, Suricata may not log HTTP/file metadata the way you expect.') }}
  </p>
</div>

<div class="alert alert-info">
  <strong>Status:</strong> <span id="svcStatus">loading…</span>
  <div class="help-block">
    {{ lang._('Apply generates') }} <code>/usr/local/etc/suricata/rules/file-extract.rules</code>,
    {{ lang._('updates EVE fileinfo + file-store in IDS, reloads IDS, restarts Suricata and this service.') }}
  </div>
  <div class="help-block">
    <strong>{{ lang._('Checklist') }}</strong>
    <ul style="margin-top:0.5em; margin-bottom:0; padding-left:1.2em;">
      <li>{{ lang._('Do the yellow box (IDS Administration: EVE syslog + HTTP → Apply on the IDS page).') }}</li>
      <li>{{ lang._('Intrusion Detection enabled with the interface(s) that see your traffic (IDS Settings).') }}</li>
      <li>{{ lang._('Here: enable "Enable file-store output" and "Enable EVE fileinfo (files)", set Protocols and extensions, then Apply.') }}</li>
      <li>{{ lang._('After other IDS changes, open this page and Apply once more.') }}</li>
      <li>{{ lang._('Logs: same messages go to syslog (program suricata2cuckoo) and to /var/log/suricata2cuckoo-events.log — tail/grep the file if General does not list them; startup STDERR from daemon(8) may still be in /var/log/suricata2cuckoo.log.') }}</li>
    </ul>
    <p class="help-block" style="margin-top:0.75em; margin-bottom:0; font-size:12px; color:#666;">
      {{ lang._('Optional: Netmap/Divert capture mode in IDS → Settings is only relevant if you want Suricata to block inline (IPS) on the wire. For passive inspection and file extraction to the sandbox, the default PCAP mode on the right interface is usually enough.') }}
    </p>
  </div>
  <div class="help-block">
    {{ lang._('Reserved local SID range:') }} <code>1000001–1000999</code>
  </div>
</div>

<div class="hidden alert alert-success" id="saveNotice">
  Settings saved.
</div>
<div class="hidden alert alert-info" id="applyResult" style="margin-top:10px;">
  <strong>{{ lang._('Last apply / restart response') }}</strong>
  <pre id="applyResultBody" style="margin:8px 0 0 0; white-space:pre-wrap; max-height:280px; overflow:auto; font-size:12px; background:transparent; border:none; padding:0;"></pre>
</div>

{{ partial("layout_partials/base_form",['fields':generalForm,'id':'frm_GeneralSettings'])}}

<hr/>
<button class="btn btn-primary" id="saveAct">{{ lang._('Save') }}</button>
<button class="btn btn-success" id="applyAct">{{ lang._('Apply') }}</button>
<button class="btn btn-default" id="restartAct">{{ lang._('Restart service') }}</button>

