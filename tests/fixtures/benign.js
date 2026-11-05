// обычный скрипт сайта: меню, ленивые картинки, сохранение темы
(function () {
    var theme = localStorage.getItem("theme") || "light";
    document.body.className = theme;

    var link = document.querySelector("a[data-menu-link]");
    if (link) {
        link.setAttribute("href", "https://example.com/help");
    }

    document.addEventListener("click", function (event) {
        var node = event.target.closest(".toggle");
        if (node) {
            node.classList.toggle("open");
        }
    });

    var picture = document.createElement("img");
    picture.src = "https://example.com/imgs/logo.png";
    picture.alt = "";
})
