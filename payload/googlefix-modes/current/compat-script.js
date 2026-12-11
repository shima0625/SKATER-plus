(function () {
    try {
        var host = String(location.hostname).toLowerCase();
        if (!/^(?:www\.)?google\.(?:com|co\.jp|co\.kr|co\.uk|com\.au|de|fr|ca|it|es|com\.tw|co\.in)$/.test(host)) return;
        if (location.pathname !== '/search') return;
        var search = String(location.search);
        // Preserve image/video/news and other search modes.
        if (/(?:^\?|&)(?:tbm|udm)=/.test(search)) return;
        if (!/(?:^\?|&)source=hp(?:&|$)/.test(search)) return;
        var query = /(?:^\?|&)q=([^&]*)/.exec(search);
        if (!query) return;
        var target = 'https://www.google.co.jp/search?q=' + query[1] +
            '&ie=UTF-8&oe=UTF-8&hl=ja&client=safari';
        // Defer navigation until the native frame-created callback has returned.
        setTimeout(function () { location.replace(target); }, 0);
    } catch (e) {}
}());
