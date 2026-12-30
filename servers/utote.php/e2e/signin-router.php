<?php
// TEST ONLY: stands in for the web server's sign-in on `php -S`, which has none. It sets REMOTE_USER from the X-Test-Remote-User
// header, so a request can name any person. Never deployed: deploy.sh does not send e2e/, and .htaccess refuses it.
// Use it with: ROUTER=e2e/signin-router.php ./run-local.sh up
if (PHP_SAPI !== 'cli-server') { http_response_code(404); exit; }
if (isset($_SERVER['HTTP_X_TEST_REMOTE_USER'])) $_SERVER['REMOTE_USER'] = $_SERVER['HTTP_X_TEST_REMOTE_USER'];
if (isset($_SERVER['HTTP_X_TEST_REDIRECT_REMOTE_USER'])) $_SERVER['REDIRECT_REMOTE_USER'] = $_SERVER['HTTP_X_TEST_REDIRECT_REMOTE_USER'];
putenv('RELAY_SIGNIN_TRUST_REMOTE_USER=1');
require __DIR__ . '/../index.php';
