<?php
/* Renders login_view.php with stand-ins for Cacti's functions and checks the
   output. Run:  php deploy/cacti/render_test.php   (exit code 1 on failure)

   login_view.php is only the page part of auth_login.php; the variables it
   reads ($ldap_error, $ldap_error_message, $action, $user_enabled, $username)
   are set by the login logic above it in the real file. */

require dirname(__FILE__) . '/render_stub.php';

$base = wm_defaults();

$fail = 0;
function wm_check($name, $ok) {
	global $fail;
	print ($ok ? "ok    " : "FAIL  ") . $name . "\n";
	if (!$ok) { $fail++; }
}
function has($html, $s) { return strpos($html, $s) !== false; }

$first = wm_render($base);
wm_check('keeps the field names Cacti reads', has($first, 'name="login_username"') && has($first, 'name="login_password"') && has($first, 'name="action" value="login"'));
wm_check('posts back to the same script', has($first, 'method="post" action="index.php"'));
wm_check('no error box on first load', !has($first, 'id="server-error"'));
wm_check('no realm picker for local auth', !has($first, 'name="realm"'));
wm_check('page is self-contained (no external URLs)', !preg_match('#(src|href)=["\']https?:#', $first));

$bad = wm_render(array_merge($base, array('action' => 'login', 'username' => 'budi')));
wm_check('failed login shows the translated message', has($bad, 'id="server-error"') && has($bad, 'data-i18n="badLogin"'));
wm_check('failed login keeps the typed username', has($bad, 'value="budi"'));

$off = wm_render(array_merge($base, array('action' => 'login', 'user_enabled' => '0')));
wm_check('disabled account shows its own message', has($off, 'data-i18n="disabled"') && !has($off, 'data-i18n="badLogin"'));

$ldap = wm_render(array_merge($base, array('ldap_error' => true, 'ldap_error_message' => '<b>LDAP down</b>')));
wm_check('LDAP error is shown, escaped', has($ldap, '&lt;b&gt;LDAP down&lt;/b&gt;') && !has($ldap, '<b>LDAP down</b>'));

$xss = wm_render(array_merge($base, array('username' => '"><script>alert(1)</script>')));
wm_check('typed username cannot break out of the attribute', !has($xss, '"><script>alert(1)</script>') && has($xss, '&quot;&gt;&lt;script&gt;'));

$realm = wm_render(array_merge($base, array('auth_method' => '3')));
wm_check('realm picker appears for LDAP auth', has($realm, 'name="realm"') && has($realm, "value='ldap' selected") && has($realm, "value='local'"));

print ($fail ? "\n$fail check(s) failed\n" : "\nall checks passed\n");
exit($fail ? 1 : 0);
