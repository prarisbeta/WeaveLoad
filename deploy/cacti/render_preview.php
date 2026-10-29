<?php
/* Writes static copies of the login page for a visual check in a browser:
     preview/login.html          first visit
     preview/login-error.html    after a wrong password
   Run:  php deploy/cacti/render_preview.php
   Then serve the preview folder (python -m http.server) and open the files. */
require dirname(__FILE__) . '/render_stub.php';

$dir = dirname(__FILE__) . '/preview';
if (!is_dir($dir)) { mkdir($dir); }

file_put_contents($dir . '/login.html', wm_render(wm_defaults()));
file_put_contents($dir . '/login-error.html', wm_render(array_merge(wm_defaults(), array('action' => 'login', 'username' => 'budi'))));
print "wrote preview/login.html and preview/login-error.html\n";
