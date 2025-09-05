<?php
// 1. Command Injection
$cmd = $_GET['cmd'];
system($cmd);

// 2. eval() injection
$code = $_POST['code'];
eval($code);

// 3. SQL Injection
$conn = mysqli_connect("localhost", "root", "", "test");
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = '$id'");

// 4. XSS via echo
echo "Hello " . $_GET['name'];

// 5. File Inclusion
include($_GET['page']);

// 6. File Disclosure
$file = $_POST['file'];
echo file_get_contents($file);

// 7. Arbitrary File Upload
move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $_FILES['f']['name']);

// 8. Insecure Deserialization
$data = $_POST['data'];
unserialize($data);

// 9. Insecure Cookie Handling
setcookie("user", $_GET['user']);

// 10. Directory Traversal
$path = $_GET['path'];
readfile("uploads/" . $path);

// 11. Weak Hash (MD5)
$pwd = $_POST['pwd'];
$hash = md5($pwd);

// 12. Weak Hash (SHA1)
$h2 = sha1($_POST['pwd']);

// 13. Hardcoded Credentials
$admin = "root";
$pass = "12345";

// 14. No HTTPS Check
$url = $_GET['url'];
file_get_contents($url);

// 15. SSRF
$image = $_POST['img'];
file_get_contents($image);

// 16. Unvalidated Redirect
header("Location: " . $_GET['redirect']);

// 17. Insecure Randomness
$token = rand();

// 18. Insecure Cryptography
$enc = base64_encode($_POST['secret']);

// 19. No CSRF Token
if ($_POST['delete']) {
    mysqli_query($conn, "DELETE FROM users WHERE id=1");
}

// 20. Buffer Injection via passthru
passthru($_GET['exec']);

// 21. popen RCE
popen($_GET['cmd'], "r");

// 22. shell_exec RCE
shell_exec($_POST['sh']);

// 23. Insecure mail() usage
mail($_POST['to'], "Hello", $_POST['msg']);

// 24. PHP Object Injection (autoload)
class Evil {
    function __wakeup() {
        system($this->cmd);
    }
}
unserialize($_GET['payload']);

// 25. Error Disclosure
if ($_GET['debug']) {
    phpinfo();
}
?>
