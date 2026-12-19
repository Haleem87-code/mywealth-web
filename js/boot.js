// Classic script (CSP forbids inline scripts): service worker registration + error-bar dismiss.
if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('service-worker.js', { updateViaCache: 'none' }).catch(function () { });
}
document.addEventListener('click', function (e) {
    var t = e.target;
    if (t && t.classList && t.classList.contains('dismiss')) {
        var ui = document.getElementById('blazor-error-ui');
        if (ui) ui.style.display = 'none';
    }
});

// Strip an OAuth fragment (#access_token / #error) before Blazor starts, so the token never sits in the
// address bar, history or NavigationManager.Uri. Kept in this closure only (never in storage); spike.js takes it once.
(function () {
    var raw = '';
    var h = window.location.hash || '';
    if (h.length > 1 && /(^#|&)(access_token|error)=/.test(h)) {
        raw = h;
        history.replaceState(null, '', window.location.pathname + window.location.search);
    }
    window.mwTakeFragment = function () { var r = raw; raw = ''; return r; };
})();
