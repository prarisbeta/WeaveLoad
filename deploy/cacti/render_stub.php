<?php
/* Stand-ins for the Cacti functions login_view.php calls, so the view can be
   rendered outside Cacti (tests and the static preview). */

function api_plugin_hook_function($name, $arg = null) { return $arg; }
function api_plugin_hook($name) { }
function read_config_option($name) { return $GLOBALS['wm_auth_method']; }

/* Renders login_view.php. $v keys: ldap_error, ldap_error_message, action,
   user_enabled, username, auth_method. */
function wm_render($v) {
	$ldap_error = $v['ldap_error'];
	$ldap_error_message = $v['ldap_error_message'];
	$action = $v['action'];
	$user_enabled = $v['user_enabled'];
	$username = $v['username'];
	$GLOBALS['wm_auth_method'] = $v['auth_method'];
	$_SERVER["PHP_SELF"] = "/index.php";
	ob_start();
	include dirname(__FILE__) . '/login_view.php';
	return ob_get_clean();
}

function wm_defaults() {
	return array('ldap_error' => false, 'ldap_error_message' => '', 'action' => '',
		'user_enabled' => '', 'username' => '', 'auth_method' => '1');
}
