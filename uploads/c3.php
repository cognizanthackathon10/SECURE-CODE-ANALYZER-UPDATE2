<?php
// ---------------- Insecure File Upload ----------------
$uploadDir = '/tmp/uploads/';
$safeName = $_FILES['file']['name'];
move_uploaded_file($_FILES['file']['tmp_name'], $uploadDir . $safeName); // #1
move_uploaded_file($_FILES['img']['tmp_name'], $uploadDir . $_FILES['img']['name']); // #2

// ---------------- Weak Error Handling ----------------
$conn = mysqli_connect("localhost", "root", "wrongpass", "testdb");
if (!$conn) {
    die("Connection failed: " . mysqli_connect_error()); // #3
}
trigger_error("Debug info: " . $conn, E_USER_ERROR); // #4

// ---------------- Weak Cryptography ----------------
$hash1 = md5($_POST['password']); // #5
$hash2 = sha1($_POST['pin']);     // #6
$hash3 = base64_encode($_POST['data']); // #7

// ---------------- SQL Injection ----------------
$id = $_GET['id'];
$query1 = "SELECT * FROM users WHERE id = " . $id; // #8
$query2 = "DELETE FROM users WHERE name = '" . $_GET['name'] . "'"; // #9
$query3 = "INSERT INTO logs VALUES (" . $_POST['log'] . ")"; // #10
$result = mysqli_query($conn, $query1);

// ---------------- Command Injection ----------------
$user_input = $_GET['cmd'];
system("ls " . $user_input); // #11
exec("ping " . $_GET['host']); // #12
shell_exec("cat " . $_GET['file']); // #13
passthru("echo " . $_GET['env']); // #14

// ---------------- Insecure Eval ----------------
$code = $_GET['code'];
eval($code); // #15
$assert_code = $_GET['assert_code'];
assert($assert_code); // #16
$replace = $_GET['replace'];
preg_replace("/test/", $replace, "dummy"); // #17 (danger if $replace is code)

// ---------------- XSS ----------------
echo $_GET['msg']; // #18
print $_POST['comment']; // #19
printf($_GET['input']); // #20
echo "<div>" . $_REQUEST['html'] . "</div>"; // #21

// ---------------- Hardcoded Secrets ----------------
$dbUser = "admin"; // #22
$dbPass = "123456"; // #23
$apiKey = "sk_test_hardcoded"; // #24

// ---------------- Insecure Session Handling ----------------
session_start();
$_SESSION['user'] = $_GET['user']; // #25
setcookie("auth", $_GET['auth']); // #26

// ---------------- Info Disclosure ----------------
phpinfo(); // #27
echo $_SERVER['SERVER_SOFTWARE']; // #28
var_dump($_SERVER); // #29

// ---------------- Insecure Include ----------------
include($_GET['page'] . ".php"); // #30
?>
