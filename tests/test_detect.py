from evilbox.detect import detect_language


def test_detect_js_extension():
    assert detect_language("weird $ php looking", path="app.js") == "js"


def test_detect_php_extension():
    assert detect_language("function foo() {}", path="app.php") == "php"


def test_detect_php_tag():
    assert detect_language("<?php echo 1;") == "php"
    assert detect_language("<?PHP echo 1;") == "php"
    assert detect_language("<?Php\techo 1;") == "php"
    assert detect_language("<?=$a;") == "php"
    assert detect_language("<? echo 1;") == "php"
    assert detect_language("<?\necho 1;") == "php"
    assert detect_language("<?@eval($_POST['x']);") == "php"
    assert detect_language("<?eval($_POST['x']);") == "php"
    assert detect_language("<html>\n<?system($_GET['c']);") == "php"


def test_detect_xml_is_not_php():
    assert detect_language('<?xml version="1.0"?><a/>') == "js"
    assert detect_language("<?phpecho 1;") == "js"


def test_detect_js_default():
    assert detect_language("const x = 1;") == "js"
    assert detect_language("a<?b") == "js"


def test_detect_explicit():
    assert detect_language("<?php echo 1;", lang="js") == "js"
