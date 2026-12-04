<?php
function requestedPreview() {
    return file_get_contents($_GET["preview"]);
}

function bundledPreview() {
    return file_get_contents(__DIR__ . "/preview.txt");
}
