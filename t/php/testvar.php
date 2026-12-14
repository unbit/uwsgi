<?php

# execute with:
# uwsgi --ini t/php/config.ini &
# curl http://localhost:8080/test.php

set_error_handler(function() {
	var_export(func_get_args());
	echo "\nFAIL\n";
	die;
});

session_start();

if( array_key_exists("t", $_SESSION) ) {
    $_SESSION["t"] = $_SESSION["t"] + 1;
} else {
    $_SESSION["t"] = 1;
}

echo "t=" . $_SESSION["t"] . "\n";
