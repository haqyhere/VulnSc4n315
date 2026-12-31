<?php
// Safe PHP corpus samples — MUST produce ZERO false positives
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = :id");
$stmt->execute(['id' => $id]);
$data = json_decode($raw, true);
?>
<div>{{ $escapedHtml }}</div>
