// Classic script (the CSP forbids inline scripts). Runs before Blazor starts:
//  1) language/direction from the saved preference (default Arabic, right-to-left) so the first paint is already correct
//  2) privacy cover while the page is hidden or losing focus (iOS app switcher snapshot must never show amounts)
//  3) service worker registration + "update available" signalling (app.js watchUpdate/applyUpdate)
//  4) OAuth fragment (#access_token / #error) moved out of the address bar before anything can read it
(function () {
    var de = document.documentElement;
    var lang = 'ar';
    try { lang = localStorage.getItem('mw.pref.lang') === 'en' ? 'en' : 'ar'; } catch (e) { }
    de.lang = lang; de.dir = lang === 'en' ? 'ltr' : 'rtl';

    var blurTimer = 0, hiddenAt = 0, hold = false, holdTimer = 0;
    var HIDDEN_LIMIT_MS = 60000;                 // must match ViewerApp.HiddenLockMs
    function cover() { de.classList.add('mw-cover'); }
    function release() { hold = false; clearTimeout(holdTimer); clearTimeout(blurTimer); de.classList.remove('mw-cover'); }
    function uncover() { if (hold) return; release(); }
    // app.js calls this once the lock screen has rendered. Fallback below: the cover can never stay stuck.
    window.mwReleaseCover = release;
    document.addEventListener('visibilitychange', function () {
        if (document.visibilityState === 'hidden') { if (!hiddenAt) hiddenAt = Date.now(); cover(); return; }
        var longAway = hiddenAt && (Date.now() - hiddenAt > HIDDEN_LIMIT_MS);
        hiddenAt = 0;
        if (longAway) {
            // The app is about to lock itself: keep the cover up until the lock screen is drawn (or 2.5 s at most).
            hold = true; cover(); clearTimeout(holdTimer); holdTimer = setTimeout(release, 2500);
        } else uncover();
    });
    window.addEventListener('pagehide', function () { if (!hiddenAt) hiddenAt = Date.now(); cover(); });
    window.addEventListener('pageshow', function () { if (!hold) uncover(); });
    window.addEventListener('focus', uncover);
    window.addEventListener('blur', function () {
        cover();
        // Safety net: if the window merely lost focus (not hidden), never leave the app covered.
        clearTimeout(blurTimer);
        blurTimer = setTimeout(function () { if (document.visibilityState === 'visible') uncover(); }, 2500);
    });
    document.addEventListener('touchstart', uncover, { capture: true, passive: true });
    document.addEventListener('pointerdown', uncover, { capture: true, passive: true });
})();

if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('service-worker.js', { updateViaCache: 'none' }).then(function (reg) {
        window.mwReg = reg;
        function notify() {
            if (reg.waiting && navigator.serviceWorker.controller) {
                window.mwUpdateReady = true;
                window.dispatchEvent(new Event('mw-update'));
            }
        }
        notify();
        reg.addEventListener('updatefound', function () {
            var w = reg.installing;
            if (!w) return;
            w.addEventListener('statechange', function () { if (w.state === 'installed') notify(); });
        });
        document.addEventListener('visibilitychange', function () {
            if (document.visibilityState === 'visible') reg.update().catch(function () { });
        });
    }).catch(function () { });
}

document.addEventListener('click', function (e) {
    var t = e.target;
    if (t && t.classList && t.classList.contains('dismiss')) {
        var ui = document.getElementById('blazor-error-ui');
        if (ui) ui.style.display = 'none';
    }
});

(function () {
    var raw = '';
    var h = window.location.hash || '';
    if (h.length > 1 && /(^#|&)(access_token|error)=/.test(h)) {
        raw = h;
        history.replaceState(null, '', window.location.pathname + window.location.search);
    }
    window.mwTakeFragment = function () { var r = raw; raw = ''; return r; };
})();
