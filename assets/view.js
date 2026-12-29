CTFd._internal.challenge.data = undefined;
CTFd._internal.challenge.renderer = null;
CTFd._internal.challenge.preRender = function () { };
CTFd._internal.challenge.render = null;
CTFd._internal.challenge.postRender = function () { };

CTFd._internal.challenge.submit = function (preview) {
    var challenge_id = parseInt(CTFd.lib.$("#challenge-id").val());
    var submission = CTFd.lib.$("#challenge-input").val().trim();

    var body = {
        challenge_id: challenge_id,
        submission: submission,
    };
    var params = {};
    if (preview) {
        params["preview"] = true;
    }

    return CTFd.api
        .post_challenge_attempt(params, body)
        .then(function (response) {
            // Themes that submit through this function (the current core
            // theme does not, see cvHookSubmissions)
            cvAfterSubmission(response, challenge_id);
            return response;
        });
};

function mergeQueryParams(parameters, queryParameters) {
    if (parameters.$queryParameters) {
        Object.keys(parameters.$queryParameters).forEach(function (parameterName) {
            queryParameters[parameterName] = parameters.$queryParameters[parameterName];
        });
    }
    return queryParameters;
}

// ---------------------------------------------------------------------------
// One challenge window at a time.
//
// CTFd runs this script again every time a challenge opens, and it does so
// BEFORE the new challenge's HTML replaces the previous one in the (hidden)
// challenge window. So nothing here may trust "whatever is in the page":
// the challenge on screen is a "view" - its id and its own root element
// (.deployment-actions) - and every answer, poll and timer belongs to the
// view it was made for. Once that view is no longer the one on screen (the
// window was closed, another challenge opened) its late answers and timers
// change nothing. State that must outlive one run of this script lives on
// window.__containersView.
var containersState = window.__containersView || (window.__containersView = {
    view: null,      // the challenge on screen: {id, root, start, timers, ...}
    watcher: null,   // waits for the next challenge's HTML
    watchTimer: null,
    hooked: false,   // window-close listener installed
    onSubmission: null  // our displaySubmissionResponse handler
});

function cvLive(view) {
    return !!view && !view.closed && containersState.view === view && view.root.isConnected;
}

function cvClearTimers(view) {
    if (!view) return;
    clearInterval(view.timers.ticker);
    clearTimeout(view.timers.queue);
    clearTimeout(view.timers.poll);
    view.timers = {};
}

// The challenge on screen changes (closed, or another one opens): its
// timers stop and its answers from now on are ignored.
function cvAbandon() {
    const view = containersState.view;
    if (view) {
        view.closed = true;
        cvClearTimers(view);
    }
    containersState.view = null;
}

// An element of this view's challenge (never one of another challenge)
function cvEl(view, id) {
    return view.root.querySelector('#' + id);
}

function cvBind(root) {
    cvAbandon();
    root.__containersBound = true;
    const view = {
        id: parseInt(root.getAttribute('data-challenge-id'), 10),
        root: root,
        start: null,             // the start (Fetch or Restart) in progress
        timers: {},
        extendExhausted: false,  // the Extend button stays disabled
        closed: false
    };
    containersState.view = view;
    return view;
}

// The view of challenge_id if it is the one on screen; binds the challenge's
// root when nothing is bound yet (inline template script, injected UI).
function cvViewFor(challenge_id) {
    const id = parseInt(challenge_id, 10);
    const current = containersState.view;
    if (cvLive(current) && current.id === id) {
        return current;
    }
    const roots = document.querySelectorAll('.deployment-actions[data-challenge-id]');
    for (let i = 0; i < roots.length; i++) {
        const root = roots[i];
        if (!root.__containersBound && parseInt(root.getAttribute('data-challenge-id'), 10) === id
                && cvExpectedId() === id) {
            return cvBind(root);
        }
    }
    return null;
}

// Id of the challenge CTFd is showing (null while it is still loading it)
function cvExpectedId() {
    const c = window.CTFd && CTFd._internal && CTFd._internal.challenge;
    const id = c && c.data ? parseInt(c.data.id, 10) : NaN;
    return Number.isInteger(id) ? id : null;
}

function clearExpiryTicker(view) {
    if (view && view.timers.ticker) {
        clearInterval(view.timers.ticker);
        view.timers.ticker = null;
    }
}

function attachExpiryTicker(view, timestampMs, expiryElement) {
    clearExpiryTicker(view);
    let resynced = false;

    const tick = function () {
        if (!cvLive(view)) {
            clearExpiryTicker(view);
            return;
        }
        expiryElement.textContent = formatExpiry(timestampMs);

        if (Date.now() >= timestampMs) {
            hideChallengeUpdate(view);
            toggleChallengeCreate(view);
            clearExpiryTicker(view);

            // Re-fetch immediately so UI and server state reconcile at expiry boundary.
            if (!resynced) {
                resynced = true;
                loadInfo(view, 'refresh');
            }
        }
    };

    tick();
    view.timers.ticker = setInterval(tick, 1000);
}

// "Extend Time" -> "Extend +10m (2 left)" once the server says how long a
// renewal is and how many are left (the challenge's own limit or the global one)
function setExtendLabel(view, minutes, left) {
    const n = parseInt(minutes, 10);
    const remaining = parseInt(left, 10);
    const btn = cvEl(view, "extend-chal");
    if (!btn) return;
    const label = btn.querySelector('small') || btn;
    view.extendExhausted = Number.isInteger(remaining) && remaining < 1;
    if (view.extendExhausted) {
        label.textContent = ' No extensions left ';
        btn.disabled = true;
        return;
    }
    if (!Number.isInteger(n) || n < 1) return;
    label.textContent = ' Extend +' + n + 'm' + (Number.isInteger(remaining) ? ' (' + remaining + ' left)' : '') + ' ';
}

function setButtonsDisabled(view, disabled) {
    ["create-chal", "extend-chal", "terminate-chal", "restart-chal"].forEach(function (id) {
        const btn = cvEl(view, id);
        if (btn) {
            btn.disabled = disabled || (id === "extend-chal" && view.extendExhausted);
        }
    });
}

function resetAlert(view) {
    const alert = cvEl(view, "deployment-info");
    alert.innerHTML = '<div class="spinner-border text-primary" role="status"><span class="visually-hidden">Loading...</span></div>';
    alert.classList.remove("alert-danger");

    // Disable buttons while loading
    setButtonsDisabled(view, true);
    return alert;
}

function enableButtons(view) {
    setButtonsDisabled(view, false);
}

function notifyBoard() {
    // Tells board.js (challenge tiles coloring) to refresh instance states
    document.dispatchEvent(new CustomEvent('containers:changed'));
}

function showButtons(view, ids, visible) {
    ids.forEach(function (id) {
        const btn = cvEl(view, id);
        if (btn) btn.classList.toggle('d-none', !visible);
    });
}

function toggleChallengeCreate(view) {
    showButtons(view, ["create-chal"], true);
    notifyBoard();
}

function hideChallengeCreate(view) {
    showButtons(view, ["create-chal"], false);
}

function toggleChallengeUpdate(view) {
    showButtons(view, ["extend-chal", "restart-chal", "terminate-chal"], true);
    notifyBoard();
}

function hideChallengeUpdate(view) {
    showButtons(view, ["extend-chal", "restart-chal", "terminate-chal"], false);
}

function calculateExpiry(date) {
    return Math.floor((new Date(date * 1000) - new Date()) / 1000 / 60);
}

function formatExpiry(timestampMs) {
    const secondsLeft = Math.floor((timestampMs - Date.now()) / 1000);
    if (secondsLeft < 0) {
        return "Expired";
    } else if (secondsLeft < 60) {
        return "Expires in " + secondsLeft + " seconds";
    } else {
        // Use floor so 60-119 seconds displays as 1 minute (no 2->1 flicker).
        const minutesLeft = Math.max(1, Math.floor(secondsLeft / 60));
        return "Expires in " + minutesLeft + " minutes";
    }
}

// An instance that is still starting (another tab started it) is asked
// for again every 2 s, for up to two minutes.
var PROVISIONING_POLL_MS = 2000;
var PROVISIONING_POLL_MAX = 60;

// The instance state of a view's challenge.
// mode "open": the first look when the challenge opens - no loading
//   indicator, the Fetch button is there at once and the answer replaces it
//   if this challenge already has an instance;
// mode "refresh": loading indicator first; mode "poll": no change until the
//   answer.
function loadInfo(view, mode, polls) {
    const alert = cvEl(view, "deployment-info");
    if (mode === "open") {
        alert.textContent = "";
        alert.classList.remove("alert-danger");
        const createBtn = cvEl(view, "create-chal");
        if (createBtn) {
            createBtn.classList.remove('d-none');
            createBtn.disabled = false;
        }
    } else if (mode === "refresh") {
        resetAlert(view);
    }
    const quiet = mode !== "refresh";

    fetch("/api/v1/containers/info/" + view.id, {
        method: "GET",
        headers: {
            "Accept": "application/json",
            "CSRF-Token": init.csrfNonce
        }
    })
        .then(response => response.json())
        .then(data => {
            if (!cvLive(view) || (quiet && view.start)) {
                return; // another challenge is on screen, or a start's answer wins
            }
            alert.textContent = ""; // Remove spinner
            alert.classList.remove("alert-danger");

            if (data.status == "not_found") {
                clearExpiryTicker(view);
                alert.textContent = "No active instance. Click 'Fetch Instance' to start.";
                hideChallengeUpdate(view);
                toggleChallengeCreate(view);
            } else if (data.status == "provisioning") {
                // Started from another tab and not ready yet: ask again
                clearExpiryTicker(view);
                alert.textContent = "Starting...";
                hideChallengeUpdate(view);
                hideChallengeCreate(view);
                const n = (polls || 0) + 1;
                if (n <= PROVISIONING_POLL_MAX) {
                    view.timers.poll = setTimeout(function () {
                        if (cvLive(view)) loadInfo(view, "poll", n);
                    }, PROVISIONING_POLL_MS);
                } else {
                    toggleChallengeCreate(view);
                }
            } else if (data.status == "running") {
                // Show connection info
                let expires = document.createElement('span');
                expires.id = "deployment-expiry";
                alert.append(expires, document.createElement('br'));
                attachExpiryTicker(view, data.expires_at, expires);

                // Display connection info based on type
                renderConnectionInfo(data.connection, alert);
                setExtendLabel(view, data.renew_minutes, data.renewals_left);
                hideChallengeCreate(view);
                toggleChallengeUpdate(view);
            } else {
                clearExpiryTicker(view);
                alert.textContent = data.error || "Unknown status";
                alert.classList.add("alert-danger");
                hideChallengeUpdate(view);
                toggleChallengeCreate(view);
            }
        })
        .catch(error => {
            console.error("[Container] Fetch error:", error);
            if (!cvLive(view) || (quiet && view.start)) {
                return;
            }
            alert.textContent = "Error fetching container info.";
            alert.classList.add("alert-danger");
            toggleChallengeCreate(view);
        })
        .finally(function () {
            if (cvLive(view) && !view.start) {
                enableButtons(view);
            }
        });
}

// Public entry point (also called by the template's inline script)
function view_container_info(challenge_id, quiet) {
    const view = cvViewFor(challenge_id);
    if (view) {
        loadInfo(view, quiet ? "open" : "refresh");
    }
}

// A correct flag ends the instance it belongs to: once the submission is
// answered, ask for the instance state again so an ended instance does not
// stay on screen. An "already solved" flag may leave a replay running, so
// the server's answer decides. No loading indicator; nothing changes until
// the answer. During a start, the start's own answer shows the state.
function cvAfterSubmission(response, challenge_id) {
    const status = response && response.data && response.data.status;
    const view = containersState.view;
    if ((status !== "correct" && status !== "already_solved") || !cvLive(view) || view.start
            || (challenge_id !== undefined && view.id !== challenge_id)) {
        return;
    }
    clearTimeout(view.timers.poll);
    loadInfo(view, "poll");
}

// CTFd.js hands every submission's answer to this handler (null by default).
// Installed once per page, a theme's own handler still runs.
function cvHookSubmissions() {
    const functions = window.CTFd && CTFd._functions && CTFd._functions.challenge;
    if (!functions || (containersState.onSubmission
            && functions.displaySubmissionResponse === containersState.onSubmission)) {
        return;
    }
    const previous = functions.displaySubmissionResponse;
    containersState.onSubmission = function (response) {
        if (typeof previous === "function") previous(response);
        cvAfterSubmission(response);
    };
    functions.displaySubmissionResponse = containersState.onSubmission;
}

// While the platform is busy starting other instances it answers 503 with
// code "busy". Fetch Instance then waits in the queue: it asks again after
// the server's Retry-After (else 3-5 s) for up to two minutes. Any other
// answer ends the wait.
var QUEUE_MAX_WAIT_MS = 120000;

function isBusyAnswer(response, data) {
    return response.status === 503 && data && data.code === "busy";
}

function queueRetryDelayMs(response) {
    let seconds = parseFloat(response.headers.get("Retry-After"));
    if (!Number.isFinite(seconds) || seconds < 1) {
        seconds = 3;
    }
    seconds = Math.min(seconds, 15);
    // Up to 2 s extra so a class that clicked together does not ask together
    return Math.round((seconds + Math.random() * 2) * 1000);
}

function showInstance(view, data, alert) {
    alert.textContent = "";
    if (data.error || !data.connection || !data.expires_at) {
        alert.textContent = data.error || "Invalid server response. Please try again.";
        alert.classList.add("alert-danger");
        toggleChallengeCreate(view);
        return;
    }
    let expires = document.createElement('span');
    expires.id = "deployment-expiry";
    alert.append(expires, document.createElement('br'));
    attachExpiryTicker(view, data.expires_at, expires);

    // Display connection info based on type
    renderConnectionInfo(data.connection, alert);
    setExtendLabel(view, data.renew_minutes, data.renewals_left);
    hideChallengeCreate(view);
    toggleChallengeUpdate(view);
}

// POST to url; on a "busy" answer wait in the queue and ask /request again.
function beginStart(view, url, fallbackMessage) {
    clearTimeout(view.timers.queue);
    const alert = resetAlert(view);
    const start = {};
    view.start = start;
    const deadline = Date.now() + QUEUE_MAX_WAIT_MS;

    function finish() {
        if (view.start === start) {
            view.start = null;
        }
        enableButtons(view);
    }

    function stillWanted() {
        // false once the challenge was closed, another one opened, or
        // another start replaced this one
        return cvLive(view) && view.start === start;
    }

    function attempt(attemptUrl) {
        fetch(attemptUrl, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "CSRF-Token": init.csrfNonce
            },
            body: JSON.stringify({ challenge_id: view.id })
        })
            .then(async response => {
                let data = {};
                try {
                    data = await response.json();
                } catch (e) {
                    // Some 429 responses may not be JSON; keep data as empty object.
                }
                if (!stillWanted()) {
                    return;
                }

                if (isBusyAnswer(response, data)) {
                    const delay = queueRetryDelayMs(response);
                    if (Date.now() + delay <= deadline) {
                        alert.classList.remove("alert-danger");
                        alert.textContent = "Starting... you are in the queue";
                        hideChallengeUpdate(view);
                        hideChallengeCreate(view);
                        // A restart has already stopped the old instance:
                        // the queue continues with a plain start
                        view.timers.queue = setTimeout(function () {
                            view.timers.queue = null;
                            if (stillWanted()) {
                                attempt("/api/v1/containers/request");
                            }
                        }, delay);
                        return;
                    }
                    alert.textContent = "The platform is still busy starting other instances. " +
                        "Please try again in a minute.";
                    alert.classList.add("alert-danger");
                    toggleChallengeCreate(view);
                    finish();
                    return;
                }

                if (!response.ok) {
                    let message = data.error || data.message;
                    if (!message && response.status === 429) {
                        message = "Too many requests. Please wait a few seconds and try again.";
                    }
                    alert.textContent = message || fallbackMessage;
                    alert.classList.add("alert-danger");
                    hideChallengeUpdate(view);
                    toggleChallengeCreate(view);
                    finish();
                    return;
                }

                showInstance(view, data, alert);
                finish();
            })
            .catch(error => {
                console.error("[Container] Request error:", error);
                if (!stillWanted()) {
                    return;
                }
                alert.textContent = fallbackMessage;
                alert.classList.add("alert-danger");
                toggleChallengeCreate(view);
                finish();
            });
    }

    attempt(url);
}

function container_request(challenge_id) {
    const view = cvViewFor(challenge_id);
    if (!view || view.start) {
        return;
    }
    beginStart(view, "/api/v1/containers/request", "Error requesting container.");
}

function container_renew(challenge_id) {
    const view = cvViewFor(challenge_id);
    if (!view) {
        return;
    }
    const alert = resetAlert(view);

    fetch("/api/v1/containers/renew", {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "CSRF-Token": init.csrfNonce
        },
        body: JSON.stringify({ challenge_id: view.id })
    })
        .then(response => response.json())
        .then(data => {
            if (!cvLive(view)) return;
            alert.textContent = ""; // Remove spinner
            if (data.error) {
                alert.textContent = data.error;
                alert.classList.add("alert-danger");
            } else {
                // Fetch updated info
                loadInfo(view, "refresh");
            }
        })
        .catch(error => {
            console.error("Fetch error:", error);
            if (!cvLive(view)) return;
            alert.textContent = "Error renewing container.";
            alert.classList.add("alert-danger");
        })
        .finally(function () {
            if (cvLive(view)) enableButtons(view);
        });
}

function container_stop(challenge_id) {
    const view = cvViewFor(challenge_id);
    if (!view) {
        return;
    }
    const alert = resetAlert(view);

    fetch("/api/v1/containers/stop", {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "CSRF-Token": init.csrfNonce
        },
        body: JSON.stringify({ challenge_id: view.id })
    })
        .then(response => response.json())
        .then(data => {
            if (!cvLive(view)) return;
            alert.textContent = ""; // Remove spinner
            if (data.error) {
                alert.textContent = data.error;
                alert.classList.add("alert-danger");
            } else {
                clearExpiryTicker(view);
                alert.textContent = "Instance terminated successfully.";
                hideChallengeUpdate(view);
                toggleChallengeCreate(view);
            }
        })
        .catch(error => {
            console.error("[Container] Stop error:", error);
            if (!cvLive(view)) return;
            alert.textContent = "Error stopping container.";
            alert.classList.add("alert-danger");
        })
        .finally(function () {
            if (cvLive(view)) enableButtons(view);
        });
}

function container_restart(challenge_id) {
    const view = cvViewFor(challenge_id);
    if (!view || view.start) {
        return;
    }
    beginStart(view, "/api/v1/containers/restart", "Error restarting container.");
}

// Without the plugin's template (a theme that has no connection_info block):
// build the controls into the challenge window of the challenge CTFd opens.
function cvInjectUi(challengeId) {
    const challengeWindow = document.getElementById('challenge-window');
    const body = challengeWindow ? challengeWindow.querySelector('.modal-body') : null;
    const idInput = challengeWindow ? challengeWindow.querySelector('#challenge-id') : null;
    if (!body || (idInput && parseInt(idInput.value, 10) !== challengeId)
            || body.querySelector('.deployment-actions')) {
        return null; // not this challenge's window (yet), or it has the controls
    }
    const containerDiv = document.createElement('div');
    containerDiv.className = 'mb-3 text-center deployment-actions deployment-actions-injected';
    containerDiv.setAttribute('data-challenge-id', String(challengeId));
    // challengeId is an integer (checked above): the only value in the handlers
    containerDiv.innerHTML = `
        <div class="alert alert-primary" id="deployment-info"></div>
        <span>
            <button onclick="container_request(${challengeId})" class="btn btn-primary" id="create-chal">
                <small style="color: white"> Fetch Instance </small>
            </button>
            <button onclick="container_renew(${challengeId})" class="btn btn-info d-none" id="extend-chal">
                <small style="color: white"> Extend Time </small>
            </button>
            <button onclick="container_restart(${challengeId})" class="btn btn-warning d-none" id="restart-chal">
                <small style="color: white"> Restart </small>
            </button>
            <button onclick="container_stop(${challengeId})" class="btn btn-danger d-none" id="terminate-chal">
                <small style="color: white"> Terminate </small>
            </button>
        </span>
    `;
    const descSection = body.querySelector('.challenge-desc');
    if (descSection) {
        descSection.after(containerDiv);
    } else {
        body.insertBefore(containerDiv, body.firstChild);
    }
    return containerDiv;
}

// Wait for the HTML of the challenge CTFd is opening, then show its state.
// The previous challenge's HTML is still in the page when this script runs:
// only a root of the expected challenge that no view used yet counts. If the
// window kept the same HTML (the same challenge re-rendered identically),
// its root is used again after a short wait.
function cvWatch() {
    const state = containersState;
    if (state.watcher) {
        state.watcher.disconnect();
        state.watcher = null;
    }
    clearTimeout(state.watchTimer);
    const started = Date.now();

    function stop() {
        if (state.watcher) {
            state.watcher.disconnect();
            state.watcher = null;
        }
        clearTimeout(state.watchTimer);
    }

    function check(final) {
        const expected = cvExpectedId();
        if (expected === null) {
            return false; // CTFd has not said which challenge opens yet
        }
        const roots = document.querySelectorAll('.deployment-actions[data-challenge-id]');
        let reuse = null;
        for (let i = 0; i < roots.length; i++) {
            const root = roots[i];
            if (!root.isConnected || parseInt(root.getAttribute('data-challenge-id'), 10) !== expected) {
                continue;
            }
            if (!root.__containersBound) {
                stop();
                loadInfo(cvBind(root), "open");
                return true;
            }
            reuse = root;
        }
        if (final) {
            const current = containersState.view;
            if (reuse && cvLive(current) && current.root === reuse) {
                stop();
                return true; // already shown (the template's own script bound it)
            }
            const root = reuse || cvInjectUi(expected);
            if (root) {
                stop();
                loadInfo(cvBind(root), "open");
                return true;
            }
        }
        return false; // not rendered yet: keep watching
    }

    if (check(false)) return;
    state.watcher = new MutationObserver(function () {
        check(false);
    });
    state.watcher.observe(document.body, { childList: true, subtree: true });
    // Fallback: the same HTML kept, a theme without the template, or nothing
    // at all (give up after 15 s)
    (function later() {
        state.watchTimer = setTimeout(function () {
            if (cvExpectedId() !== null && Date.now() - started >= 1500 && check(true)) {
                return;
            }
            if (Date.now() - started < 15000) {
                later();
            } else {
                stop();
            }
        }, 300);
    })();
}

// Initialize: this script runs once per challenge opened
(function () {
    // The previous challenge's timers end here; its late answers are ignored
    cvAbandon();
    if (!containersState.hooked) {
        containersState.hooked = true;
        // Bootstrap's modal events bubble: closing the challenge window
        // stops what belongs to the challenge that was on screen
        document.addEventListener('hidden.bs.modal', function (event) {
            if (event.target && event.target.id === 'challenge-window') {
                cvAbandon();
            }
        });
    }
    cvHookSubmissions();
    cvWatch();
})();

function copyTextToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
        return navigator.clipboard.writeText(text);
    }
    // Fallback for non-secure contexts (plain http): temporary textarea + execCommand.
    return new Promise(function (resolve, reject) {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.setAttribute('readonly', '');
        textarea.style.position = 'fixed';
        textarea.style.top = '-9999px';
        textarea.style.left = '-9999px';
        document.body.appendChild(textarea);
        textarea.select();
        try {
            const ok = document.execCommand('copy');
            document.body.removeChild(textarea);
            ok ? resolve() : reject(new Error('execCommand copy failed'));
        } catch (e) {
            document.body.removeChild(textarea);
            reject(e);
        }
    });
}

function makeCopyable(element, textToCopy) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn btn-sm btn-outline-secondary';
    button.title = 'Copy';
    button.setAttribute('aria-label', 'Copy to clipboard');
    button.textContent = '\u{1F4CB}'; // 📋
    button.style.marginLeft = '0.4em';
    button.style.padding = '0 0.3em';
    button.style.fontSize = '0.75em';
    button.style.lineHeight = '1.4';
    button.style.verticalAlign = 'middle';

    button.addEventListener('click', function () {
        const text = (textToCopy !== undefined && textToCopy !== null)
            ? textToCopy
            : element.textContent;
        copyTextToClipboard(text)
            .then(function () {
                button.textContent = '✓'; // ✓
                setTimeout(function () {
                    button.textContent = '\u{1F4CB}';
                }, 1500);
            })
            .catch(function (err) {
                console.error('[Container] Copy failed:', err);
            });
    });

    element.after(button);
    return button;
}

// One row per labelled endpoint, in the order the admin listed them:
// "label" badge, then an "open" link for http/https or a copyable command
// for ssh ("ssh user@host -p PORT") and tcp ("nc host port").
// Built with textContent / DOM properties only.
function renderEndpoints(endpoints, parent) {
    const list = document.createElement('div');
    list.className = 'container-endpoints';
    list.style.textAlign = 'left';
    list.style.display = 'inline-block';

    endpoints.forEach(function (ep) {
        if (!ep || typeof ep !== 'object') return;
        const row = document.createElement('div');
        row.className = 'container-endpoint';
        row.style.margin = '0.3em 0';

        const badge = document.createElement('span');
        badge.className = 'badge bg-secondary badge-secondary';
        badge.style.marginRight = '0.5em';
        badge.style.minWidth = '5em';
        badge.style.display = 'inline-block';
        badge.textContent = String(ep.label || ep.protocol || 'port').replace(/_/g, ' ');
        badge.title = String(ep.protocol || '');
        row.append(badge);

        const url = typeof ep.url === 'string' ? ep.url : '';
        if ((ep.protocol === 'http' || ep.protocol === 'https') && /^https?:\/\//i.test(url)) {
            const link = document.createElement('a');
            link.href = url;
            link.textContent = url;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            row.append(link);
            makeCopyable(link, url);
        } else {
            const code = document.createElement('code');
            code.textContent = String(ep.command || url || ((ep.host || '') + ':' + (ep.port || '')));
            row.append(code);
            makeCopyable(code);
        }
        list.append(row);
    });
    parent.append(list);
}

function appendConnectionNote(connection, parent) {
    if (!connection.info) return;
    if (parent.lastChild && parent.lastChild.tagName != 'BR') parent.append(document.createElement('br'));
    const info = document.createElement('small');
    info.textContent = connection.info;
    parent.append(info);
}

function renderConnectionInfo(connection, parent) {
    if (!connection || typeof connection !== "object") {
        let info = document.createElement('small');
        info.textContent = 'Connection details are not ready yet. Please refresh in a moment.';
        parent.append(info);
        return;
    }

    // Labelled endpoints (current servers)
    if (Array.isArray(connection.endpoints) && connection.endpoints.length > 0) {
        renderEndpoints(connection.endpoints, parent);
        appendConnectionNote(connection, parent);
        return;
    }

    // Below: instances started before labelled ports existed

    // Prioritize URL List (Multi-port Subdomain)
    if (connection.type == "url_list" && connection.urls) {
        connection.urls.forEach(function (item) {
            let link = document.createElement('a');
            link.href = item.url;
            link.textContent = item.url;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            parent.append(link, document.createElement('br'));
        });
        appendConnectionNote(connection, parent);
        return; // Stop here if handled
    }

    if (connection.ports && Object.keys(connection.ports).length > 0) {
        // Multi-port logic (Host:Port fallback)
        if (connection.type == "tcp" || connection.type == "nc") {
            let ports = Object.values(connection.ports).join(', ');
            let code = document.createElement('code');
            code.textContent = 'nc ' + connection.host + " " + ports;
            parent.append(code);
            makeCopyable(code);
        } else if (connection.type == "http" || connection.type == "web") {
            for (let internal in connection.ports) {
                let external = connection.ports[internal];
                let link = document.createElement('a');
                link.href = 'http://' + connection.host + ":" + external;
                link.textContent = 'http://' + connection.host + ":" + external;
                link.target = '_blank';
                parent.append(link, document.createElement('br'));
            }
        } else if (connection.type == "ssh") {
            for (let internal in connection.ports) {
                let external = connection.ports[internal];
                let code = document.createElement('code');
                code.textContent = 'ssh -p ' + external + ' <username>@' + connection.host;
                parent.append(code);
                makeCopyable(code);
                parent.append(document.createElement('br'));
            }
        } else {
            // Default/Custom
            for (let internal in connection.ports) {
                let external = connection.ports[internal];
                let code = document.createElement('code');
                code.textContent = connection.host + ":" + external;
                parent.append(code);
                makeCopyable(code);
                parent.append(document.createElement('br'));
            }
        }
    } else {
        // Legacy single port
        if (connection.type == "tcp" || connection.type == "nc") {
            let codeElement = document.createElement('code');
            codeElement.textContent = 'nc ' + connection.host + " " + connection.port;
            parent.append(codeElement);
            makeCopyable(codeElement);
        } else if (connection.type == "ssh") {
            let codeElement = document.createElement('code');
            codeElement.textContent = 'ssh -p ' + connection.port + ' <username>@' + connection.host;
            parent.append(codeElement);
            makeCopyable(codeElement);
        } else if (connection.type == "url") {
            let link = document.createElement('a');
            let url = connection.url || ('https://' + connection.host);
            link.href = url;
            link.textContent = url;
            link.target = '_blank';
            parent.append(link);
        } else if (connection.type == "http" || connection.type == "web") {
            let link = document.createElement('a');
            link.href = 'http://' + connection.host + ":" + connection.port;
            link.textContent = 'http://' + connection.host + ":" + connection.port;
            link.target = '_blank';
            parent.append(link);
        } else if (connection.type == "https") {
            let link = document.createElement('a');
            link.href = 'https://' + connection.host;
            link.textContent = 'https://' + connection.host;
            link.target = '_blank';
            parent.append(link);
        } else if (connection.type == "url_list") {
            // Redundant fallback (should be handled above), but kept for safety if .urls is empty
            // Just show generic host
            let codeElement = document.createElement('code');
            codeElement.textContent = connection.host;
            parent.append(codeElement);
            makeCopyable(codeElement);
        } else {
            let codeElement = document.createElement('code');
            codeElement.textContent = connection.host + ":" + connection.port;
            parent.append(codeElement);
            makeCopyable(codeElement);
        }
    }

    // Append info text if available
    appendConnectionNote(connection, parent);
}