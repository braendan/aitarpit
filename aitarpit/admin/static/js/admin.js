/* AI Tarpit Admin - API wrapper for the session-authenticated admin UI.
 *
 * After signing in, the browser sends the HttpOnly admin session cookie
 * automatically; no token is embedded in the page source. Every call adds the
 * CSRF header the server requires on cookie-authenticated state changes, and a
 * 403 (expired or missing session) sends the operator back to the sign-in page.
 */

/** CSRF header name/value expected by the admin server (CSRF_HEADER/CSRF_VALUE). */
const ADMIN_CSRF_HEADER = 'X-Requested-With';
const ADMIN_CSRF_VALUE = 'aitarpit-admin';

/**
 * Fetch an admin API endpoint with the session cookie and the CSRF header.
 * @param {string} url
 * @param {object} options - fetch options (body may be an object)
 * @returns {Promise<object>} the parsed API envelope
 */
async function adminFetch(url, options = {}) {
    const headers = {
        'Content-Type': 'application/json',
        [ADMIN_CSRF_HEADER]: ADMIN_CSRF_VALUE,
        ...(options.headers || {}),
    };
    const envelope = await apiFetch(url, { ...options, headers });
    if (envelope && envelope.status_code === 403) {
        const here = window.location.pathname + window.location.search;
        window.location.href = `/admin/login?next=${encodeURIComponent(here)}`;
    }
    return envelope;
}

/**
 * Show one of the standard loading/results/error sections, hiding the others.
 * Missing sections are ignored, so pages may omit the ones they do not use.
 * @param {'loading'|'results'|'error'|'none'} section
 */
function showSection(section) {
    [['loading', 'loading-section'], ['results', 'results-section'], ['error', 'error-section']]
        .forEach(([name, id]) => {
            const el = document.getElementById(id);
            if (el) el.style.display = section === name ? '' : 'none';
        });
}

/**
 * Render an inline error message into the standard error section.
 * @param {string} message
 */
function showError(message) {
    const el = document.getElementById('error-message');
    if (el) el.textContent = message;
    showSection('error');
}

/**
 * Format an epoch-seconds timestamp as a short local date-time string.
 * @param {number} ts
 * @returns {string}
 */
function formatTs(ts) {
    if (!ts) return '';
    return new Date(ts * 1000).toISOString().replace('T', ' ').slice(0, 19);
}

/** Badge class per event severity. */
const SEVERITY_BADGE = {
    info: 'badge-neutral', low: 'badge-info', medium: 'badge-warning',
    high: 'badge-danger', critical: 'badge-critical',
};

/** Badge class per session classification. */
const CLASS_BADGE = {
    ai_agent: 'badge-danger', scanner: 'badge-warning', human: 'badge-success', unknown: 'badge-neutral',
};

/** Display label per session classification. */
const CLASS_LABEL = {
    ai_agent: 'AI Agent', scanner: 'Scanner', human: 'Human', unknown: 'Unknown',
};
