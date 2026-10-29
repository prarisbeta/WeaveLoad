<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title><?php print htmlspecialchars(api_plugin_hook_function("login_title", "Masuk | Wimax Monitoring")); ?></title>
<style>
:root {
  --bg: #F8FAFC;
  --card: #FFFFFF;
  --ink: #0F172A;
  --muted: #475569;
  --line: #E2E8F0;
  --field: #64748B;
  --primary: #1E3A8A;
  --primary-hover: #172E6E;
  --on-primary: #FFFFFF;
  --ring: #3B82F6;
  --danger: #B91C1C;
  --danger-bg: #FEF2F2;
  --danger-line: #FECACA;
  --warn: #92400E;
  --shadow: 0 1px 2px rgba(15, 23, 42, .06), 0 12px 32px rgba(15, 23, 42, .08);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0B1220;
    --card: #111B2E;
    --ink: #E2E8F0;
    --muted: #94A3B8;
    --line: #243148;
    --field: #7C8CA5;
    --primary: #2563EB;
    --primary-hover: #1D4ED8;
    --ring: #60A5FA;
    --danger: #FCA5A5;
    --danger-bg: #3B1219;
    --danger-line: #7F1D1D;
    --warn: #FCD34D;
    --shadow: 0 1px 2px rgba(0, 0, 0, .4), 0 12px 32px rgba(0, 0, 0, .35);
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0;
  min-height: 100vh;
  min-height: 100dvh;
  display: grid;
  place-items: center;
  padding: 24px 16px;
  background: var(--bg);
  color: var(--ink);
  font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
}
.card {
  width: 100%;
  max-width: 400px;
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 16px;
  box-shadow: var(--shadow);
  padding: 32px 28px 24px;
}
.brand { display: flex; flex-direction: column; align-items: center; text-align: center; margin-bottom: 24px; }
.mark {
  width: 48px; height: 48px; border-radius: 12px;
  display: grid; place-items: center;
  background: var(--primary); color: var(--on-primary);
  margin-bottom: 16px;
}
.mark svg { width: 26px; height: 26px; }
h1 { margin: 0 0 4px; font-size: 22px; line-height: 1.25; font-weight: 650; letter-spacing: -.01em; }
.sub { margin: 0; font-size: 14px; color: var(--muted); }

.alert {
  display: flex; gap: 10px; align-items: flex-start;
  margin: 0 0 16px; padding: 12px 14px;
  border: 1px solid var(--danger-line); border-radius: 10px;
  background: var(--danger-bg); color: var(--danger);
  font-size: 14px;
}
.alert svg { flex: none; width: 18px; height: 18px; margin-top: 2px; }

.field { margin-bottom: 16px; }
label { display: block; margin-bottom: 6px; font-size: 14px; font-weight: 600; }
.control { position: relative; }
input[type=text], input[type=password], select {
  width: 100%; height: 48px; padding: 0 14px;
  font: inherit; color: var(--ink);
  background: transparent;
  border: 1px solid var(--field); border-radius: 10px;
  transition: border-color .15s, box-shadow .15s;
}
select option { color: #0F172A; background: #FFFFFF; }
input.has-toggle { padding-right: 104px; }
input:hover, select:hover { border-color: var(--ink); }
input:focus, select:focus { outline: none; border-color: var(--ring); box-shadow: 0 0 0 3px color-mix(in srgb, var(--ring) 35%, transparent); }
input[aria-invalid=true] { border-color: var(--danger); }
.toggle {
  position: absolute; top: 2px; right: 2px; height: 44px; min-width: 44px; padding: 0 12px;
  border: 0; border-radius: 8px; background: transparent; color: var(--muted);
  font: inherit; font-size: 14px; font-weight: 600; cursor: pointer;
}
.toggle:hover { color: var(--ink); background: color-mix(in srgb, var(--ink) 6%, transparent); }
.toggle:focus-visible, .lang button:focus-visible, .btn:focus-visible {
  outline: 3px solid var(--ring); outline-offset: 2px;
}
.hint { margin: 6px 0 0; font-size: 13px; line-height: 20px; color: var(--muted); }
.hint:empty { margin: 0; }
.hint.warn { color: var(--warn); }
.hint.err { color: var(--danger); }
.extras { font-size: 14px; }
.extras:empty { display: none; }

.btn {
  width: 100%; height: 48px; margin-top: 8px;
  display: inline-flex; align-items: center; justify-content: center; gap: 10px;
  border: 0; border-radius: 10px;
  background: var(--primary); color: var(--on-primary);
  font: inherit; font-weight: 650; cursor: pointer;
  transition: background .15s;
}
.btn:hover { background: var(--primary-hover); }
.btn[disabled] { opacity: .75; cursor: progress; }
.btn.busy::before {
  content: "";
  width: 18px; height: 18px; border-radius: 50%;
  border: 2px solid color-mix(in srgb, var(--on-primary) 35%, transparent);
  border-top-color: var(--on-primary);
  animation: spin .8s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }

.foot {
  display: flex; justify-content: space-between; align-items: center; gap: 12px;
  margin-top: 24px; padding-top: 16px; border-top: 1px solid var(--line);
  font-size: 13px; color: var(--muted);
}
.lang { display: flex; gap: 4px; flex: none; }
.lang button {
  min-width: 44px; height: 32px; padding: 0 8px; border: 1px solid transparent; border-radius: 8px;
  background: transparent; color: var(--muted); font: inherit; font-size: 13px; font-weight: 600; cursor: pointer;
}
.lang button[aria-pressed=true] { color: var(--ink); border-color: var(--line); background: color-mix(in srgb, var(--ink) 6%, transparent); }
.lang button:hover { color: var(--ink); }

@media (max-width: 420px) {
  body { padding: 16px 12px; }
  .card { padding: 24px 20px 20px; border-radius: 14px; }
}
@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; }
  .btn.busy::before { animation-duration: 2.4s; }
}
</style>
</head>
<body>
<?php
/* Message shown above the form. An LDAP error is the server's own text and is
   shown as is; the two built-in messages are translated by the script below. */
$wm_text = array(
	'badLogin' => 'Nama pengguna atau password salah. Periksa kembali, lalu coba lagi.',
	'disabled' => 'Akun pengguna dinonaktifkan. Hubungi administrator jaringan.'
);
$wm_key = '';
$wm_ldap = '';
if ($ldap_error) {
	$wm_ldap = $ldap_error_message;
} else {
	if ($action == "login") {
		$wm_key = 'badLogin';
	}
	if ($user_enabled == "0") {
		$wm_key = 'disabled';
	}
}
?>
<main class="card">
  <div class="brand">
    <div class="mark" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M7 15l4-5 3 3 5-7"/></svg>
    </div>
    <h1 data-i18n="title">Wimax Monitoring</h1>
    <p class="sub" data-i18n="subtitle">Masuk untuk melihat grafik dan status jaringan.</p>
  </div>

<?php if ($wm_ldap !== '' || $wm_key !== '') { ?>
  <div class="alert" id="server-error" role="alert">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/></svg>
<?php if ($wm_key !== '') { ?>
    <span id="server-error-text" data-i18n="<?php print $wm_key; ?>"><?php print $wm_text[$wm_key]; ?></span>
<?php } else { ?>
    <span id="server-error-text"><?php print htmlspecialchars($wm_ldap); ?></span>
<?php } ?>
  </div>
<?php } ?>

  <form name="login" id="login-form" method="post" action="<?php print htmlspecialchars(basename($_SERVER["PHP_SELF"])); ?>" novalidate>
    <input type="hidden" name="action" value="login">

    <div class="field">
      <label for="login_username" data-i18n="username">Nama pengguna</label>
      <div class="control">
        <input type="text" id="login_username" name="login_username" value="<?php print htmlspecialchars($username); ?>" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" aria-describedby="username-hint" required>
      </div>
      <p class="hint err" id="username-hint" aria-live="polite"></p>
    </div>

    <div class="field">
      <label for="login_password" data-i18n="password">Password</label>
      <div class="control">
        <input type="password" id="login_password" name="login_password" class="has-toggle" autocomplete="current-password" aria-describedby="password-hint" required>
        <button type="button" class="toggle" id="toggle" aria-controls="login_password" data-i18n="show">Tampilkan</button>
      </div>
      <p class="hint" id="password-hint" aria-live="polite"></p>
    </div>
<?php
if (read_config_option("auth_method") == "3" || api_plugin_hook_function('login_realms_exist')) {
	$realms = api_plugin_hook_function('login_realms', array("local" => array("name" => "Local", "selected" => false), "ldap" => array("name" => "LDAP", "selected" => true)));
?>
    <div class="field">
      <label for="realm">Realm</label>
      <select name="realm" id="realm"><?php
	if (sizeof($realms)) {
		foreach ($realms as $name => $realm) {
			print "<option value='" . htmlspecialchars($name, ENT_QUOTES) . "'" . ($realm["selected"] ? " selected" : "") . ">" . htmlspecialchars($realm["name"]) . "</option>\n";
		}
	}
?></select>
    </div>
<?php } ?>

    <div class="extras"><?php
api_plugin_hook_function("login_before", array('ldap_error' => $ldap_error, 'ldap_error_message' => $ldap_error_message, 'username' => $username, 'user_enabled' => $user_enabled, 'action' => $action));
?></div>

    <button type="submit" class="btn" id="submit" data-i18n="signin">Masuk</button>
    <div class="extras"><?php api_plugin_hook('login_after'); ?></div>
  </form>

  <div class="foot">
    <span data-i18n="help">Lupa password? Hubungi administrator jaringan.</span>
    <div class="lang" role="group" aria-label="Bahasa / Language">
      <button type="button" data-lang="id" aria-pressed="true">ID</button>
      <button type="button" data-lang="en" aria-pressed="false">EN</button>
    </div>
  </div>
</main>

<script>
(function () {
  var T = {
    id: {
      title: "Wimax Monitoring",
      subtitle: "Masuk untuk melihat grafik dan status jaringan.",
      username: "Nama pengguna", password: "Password",
      show: "Tampilkan", hide: "Sembunyikan",
      signin: "Masuk", working: "Memproses…",
      help: "Lupa password? Hubungi administrator jaringan.",
      badLogin: "Nama pengguna atau password salah. Periksa kembali, lalu coba lagi.",
      disabled: "Akun pengguna dinonaktifkan. Hubungi administrator jaringan.",
      needUser: "Isi nama pengguna.", needPass: "Isi password.",
      caps: "Caps Lock aktif.",
      page: "Masuk | Wimax Monitoring"
    },
    en: {
      title: "Wimax Monitoring",
      subtitle: "Sign in to view network graphs and status.",
      username: "Username", password: "Password",
      show: "Show", hide: "Hide",
      signin: "Sign in", working: "Signing in…",
      help: "Forgot your password? Contact the network administrator.",
      badLogin: "Wrong username or password. Check them and try again.",
      disabled: "This user account is disabled. Contact the network administrator.",
      needUser: "Enter your username.", needPass: "Enter your password.",
      caps: "Caps Lock is on.",
      page: "Sign in | Wimax Monitoring"
    }
  };
  var $ = function (id) { return document.getElementById(id); };
  var form = $("login-form"), user = $("login_username"), pass = $("login_password");
  var toggle = $("toggle"), btn = $("submit");
  var uHint = $("username-hint"), pHint = $("password-hint");
  var lang = "id", busy = false;

  function pick() {
    var saved = null;
    try { saved = localStorage.getItem("wm_lang"); } catch (e) {}
    if (saved === "id" || saved === "en") return saved;
    var n = (navigator.language || "id").toLowerCase();
    return n.indexOf("id") === 0 || n.indexOf("in") === 0 ? "id" : "en";
  }

  function apply(l) {
    lang = l;
    document.documentElement.lang = l;
    document.title = T[l].page;
    var els = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < els.length; i++) {
      var k = els[i].getAttribute("data-i18n");
      if (els[i].id === "toggle") { els[i].textContent = T[l][pass.type === "password" ? "show" : "hide"]; continue; }
      if (els[i].id === "submit") { els[i].textContent = T[l][busy ? "working" : "signin"]; continue; }
      if (T[l][k]) els[i].textContent = T[l][k];
    }
    var bs = document.querySelectorAll(".lang button");
    for (var j = 0; j < bs.length; j++) bs[j].setAttribute("aria-pressed", bs[j].getAttribute("data-lang") === l ? "true" : "false");
  }

  function setBusy(on) {
    busy = on;
    btn.disabled = on;
    btn.className = on ? "btn busy" : "btn";
    btn.textContent = T[lang][on ? "working" : "signin"];
  }

  toggle.addEventListener("click", function () {
    var hidden = pass.type === "password";
    pass.type = hidden ? "text" : "password";
    toggle.textContent = T[lang][hidden ? "hide" : "show"];
    pass.focus();
  });

  function caps(e) {
    if (!e.getModifierState) return;
    var on = e.getModifierState("CapsLock");
    pHint.className = "hint" + (on ? " warn" : "");
    pHint.textContent = on ? T[lang].caps : "";
  }
  pass.addEventListener("keydown", caps);
  pass.addEventListener("keyup", caps);
  pass.addEventListener("blur", function () { pHint.textContent = ""; pHint.className = "hint"; });

  function mark(input, hint, msg) {
    input.setAttribute("aria-invalid", msg ? "true" : "false");
    hint.textContent = msg || "";
    hint.className = "hint err";
  }
  user.addEventListener("input", function () { if (user.value) mark(user, uHint, ""); });
  pass.addEventListener("input", function () { if (pass.value && pHint.className.indexOf("err") > -1) mark(pass, pHint, ""); });

  form.addEventListener("submit", function (e) {
    if (busy) { e.preventDefault(); return; }
    var bad = null;
    mark(user, uHint, ""); mark(pass, pHint, "");
    if (!user.value.trim()) { mark(user, uHint, T[lang].needUser); bad = user; }
    if (!pass.value) { mark(pass, pHint, T[lang].needPass); bad = bad || pass; }
    if (bad) { e.preventDefault(); bad.focus(); return; }
    setBusy(true);
  });

  // Back/forward cache can restore the page with the button still disabled.
  window.addEventListener("pageshow", function () { setBusy(false); });

  var langBtns = document.querySelectorAll(".lang button");
  for (var i = 0; i < langBtns.length; i++) {
    langBtns[i].addEventListener("click", function () {
      var l = this.getAttribute("data-lang");
      try { localStorage.setItem("wm_lang", l); } catch (e) {}
      apply(l);
    });
  }

  apply(pick());
  user.focus();
})();
</script>
</body>
</html>
