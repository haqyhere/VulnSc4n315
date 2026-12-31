<?php
// Vulnerable PHP corpus samples (STATIC ONLY)
$id = $_GET['id'];
mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET['id']);
shell_exec("ping -c 1 " . $host);
$obj = unserialize($raw);
?>
<div>{!! $unsafeHtml !!}</div>
