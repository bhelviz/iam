<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';

// Unambiguous characters (no 0/O, 1/I/L)
$alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
$code = '';
for ($i = 0; $i < CAPTCHA_LENGTH; $i++) {
    $code .= $alphabet[random_int(0, strlen($alphabet) - 1)];
}
$_SESSION['captcha'] = ['code' => $code, 'time' => time()];

$w = 200;
$h = 60;
$img = imagecreatetruecolor($w, $h);
imagefilledrectangle($img, 0, 0, $w, $h, imagecolorallocate($img, 244, 246, 250));

// background noise
for ($i = 0; $i < 600; $i++) {
    $c = imagecolorallocate($img, random_int(150, 220), random_int(150, 220), random_int(150, 220));
    imagesetpixel($img, random_int(0, $w - 1), random_int(0, $h - 1), $c);
}
for ($i = 0; $i < 6; $i++) {
    $c = imagecolorallocate($img, random_int(120, 200), random_int(120, 200), random_int(120, 200));
    imageline($img, random_int(0, $w), random_int(0, $h), random_int(0, $w), random_int(0, $h), $c);
}

$fonts = ['C:/Windows/Fonts/arialbd.ttf', 'C:/Windows/Fonts/verdanab.ttf', 'C:/Windows/Fonts/arial.ttf',
          '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'];
$font = null;
foreach ($fonts as $f) {
    if (is_readable($f)) { $font = $f; break; }
}

$x = 14;
for ($i = 0; $i < strlen($code); $i++) {
    $col = imagecolorallocate($img, random_int(10, 90), random_int(20, 90), random_int(60, 140));
    if ($font && function_exists('imagettftext')) {
        imagettftext($img, random_int(22, 27), random_int(-25, 25), $x, random_int(38, 48), $col, $font, $code[$i]);
        $x += 30;
    } else {
        imagestring($img, 5, $x, random_int(15, 30), $code[$i], $col);
        $x += 28;
    }
}

// foreground strike lines
for ($i = 0; $i < 3; $i++) {
    $c = imagecolorallocate($img, random_int(60, 140), random_int(60, 140), random_int(60, 140));
    imageline($img, 0, random_int(10, $h - 10), $w, random_int(10, $h - 10), $c);
}

header('Content-Type: image/png');
header('Cache-Control: no-store, no-cache, must-revalidate');
imagepng($img);
imagedestroy($img);
