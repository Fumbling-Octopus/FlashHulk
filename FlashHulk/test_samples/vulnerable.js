/**
 * Test file containing known DOM clobbering vulnerable patterns
 * These patterns are based on real-world vulnerabilities found by TheHulk
 */

// =============================================================================
// PATTERN 1: Webpack-style (CVE-2024-43788)
// document.currentScript.src used to determine script base URL
// =============================================================================
(function() {
    var doc = document;
    if (doc.currentScript) {
        var scriptUrl = doc.currentScript.src;
        // Later used to load other scripts
        var script = document.createElement('script');
        script.src = scriptUrl.replace(/[^/]+$/, 'chunk.js');
        document.body.appendChild(script);
    }
})();

// =============================================================================
// PATTERN 2: Google API Client Library style
// document.scripts used to find configuration
// =============================================================================
(function() {
    var scripts = document.scripts || document.getElementsByTagName('script');
    for (var i = 0; i < scripts.length; i++) {
        var script = scripts[i];
        if (script.src && script.src.indexOf('api.js') !== -1) {
            var config = script.textContent;
            if (config) {
                // Dangerous: executing user-controlled content
                new Function('return (' + config + ')')();
            }
        }
    }
})();

// =============================================================================
// PATTERN 3: MathJax-style (CVE-2024-43805)
// window.MathJax checked for undefined and used for configuration
// =============================================================================
if (!window.MathJax) {
    window.MathJax = {};
}
if (window.MathJax.AuthorConfig && window.MathJax.AuthorConfig.root) {
    // Load scripts from author-configured root
    var script = document.createElement('script');
    script.src = window.MathJax.AuthorConfig.root + '/MathJax.js';
    document.head.appendChild(script);
}

// =============================================================================
// PATTERN 4: Plotly-style
// Nested window property lookup
// =============================================================================
if (window.PLOTLYENV && window.PLOTLYENV.BASE_URL) {
    fetch(window.PLOTLYENV.BASE_URL + '/api/data')
        .then(response => response.json())
        .then(data => console.log(data));
}

// =============================================================================
// PATTERN 5: Generic data attribute loading
// data-* attributes loaded from currentScript
// =============================================================================
(function() {
    var script = document.currentScript;
    if (script) {
        var apiUrl = script.dataset.api || script.getAttribute('data-api');
        var domain = script.dataset.domain || script.getAttribute('data-domain');
        if (apiUrl) {
            // CSRF risk: attacker controls the API endpoint
            fetch(apiUrl, {
                method: 'POST',
                body: JSON.stringify({domain: domain})
            });
        }
    }
})();

// =============================================================================
// PATTERN 6: getElementById without validation
// Element content used unsafely
// =============================================================================
var configElement = document.getElementById('app-config');
if (configElement) {
    var config = JSON.parse(configElement.innerHTML);
    if (config.scriptUrl) {
        var s = document.createElement('script');
        s.src = config.scriptUrl;
        document.body.appendChild(s);
    }
}

// =============================================================================
// PATTERN 7: Named form elements
// document.forms used to access form elements
// =============================================================================
var loginForm = document.forms['login'];
if (loginForm) {
    loginForm.action = loginForm.dataset.action || '/api/login';
    // If action is clobbered, form submits to attacker
}

// =============================================================================
// PATTERN 8: Dynamic import with clobberable URL
// =============================================================================
var moduleUrl = window.APP_CONFIG && window.APP_CONFIG.moduleUrl;
if (moduleUrl) {
    import(moduleUrl).then(module => {
        module.init();
    });
}

// =============================================================================
// PATTERN 9: Location assignment
// Open redirect via clobbered value
// =============================================================================
var redirectUrl = window.redirectConfig && window.redirectConfig.url;
if (redirectUrl) {
    window.location = redirectUrl;
}

// =============================================================================
// PATTERN 10: innerHTML assignment with clobbered data
// XSS via innerHTML
// =============================================================================
var contentElement = document.getElementById('dynamic-content');
var contentData = window.contentData || {};
if (contentElement && contentData.html) {
    contentElement.innerHTML = contentData.html;
}
