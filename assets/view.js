CTFd._internal.challenge.data = undefined;
CTFd._internal.challenge.renderer = null;
CTFd._internal.challenge.preRender = function () { };
CTFd._internal.challenge.render = null;
CTFd._internal.challenge.postRender = function () { };

CTFd._internal.challenge.submit = function (preview) {
    var challenge_id = parseInt(CTFd.lib.$("#challenge-id").val());
    var submission = CTFd.lib.$("#challenge-input").val().trim();

    let alert = resetAlert();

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
            if (response.status === 429) return response; // Rate limit
            if (response.status === 403) return response; // Not logged in / CTF paused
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

var expiryTickerInterval = null;
var expiryResyncTriggered = false;
// The start (Fetch or Restart) the page is waiting for: {alert, timer}
var currentStart = null;

// True while a start runs, or waits in the queue, for the challenge on
// screen. A start left behind by a closed challenge does not count.
function startPendingHere() {
    return currentStart !== null && currentStart.alert.isConnected;
}

function clearExpiryTicker() {
    if (expiryTickerInterval) {
        clearInterval(expiryTickerInterval);
        expiryTickerInterval = null;
    }
}

function attachExpiryTicker(challenge_id, timestampMs, expiryElement) {
    clearExpiryTicker();
    expiryResyncTriggered = false;

    const tick = function () {
        expiryElement.textContent = formatExpiry(timestampMs);

        if (Date.now() >= timestampMs) {
            hideChallengeUpdate();
            toggleChallengeCreate();
            clearExpiryTicker();

            // Re-fetch immediately so UI and server state reconcile at expiry boundary.
            if (!expiryResyncTriggered) {
                expiryResyncTriggered = true;
                view_container_info(challenge_id);
            }
        }
    };

    tick();
    expiryTickerInterval = setInterval(tick, 1000);
}

// Set when the instance has no renewal left: the Extend button stays disabled
var extendExhausted = false;

// "Extend Time" -> "Extend +10m (2 left)" once the server says how long a
// renewal is and how many are left (the challenge's own limit or the global one)
function setExtendLabel(minutes, left) {
    const n = parseInt(minutes, 10);
    const remaining = parseInt(left, 10);
    const btn = document.getElementById("extend-chal");
    if (!btn) return;
    const label = btn.querySelector('small') || btn;
    extendExhausted = Number.isInteger(remaining) && remaining < 1;
    if (extendExhausted) {
        label.textContent = ' No extensions left ';
        btn.disabled = true;
        return;
    }
    if (!Number.isInteger(n) || n < 1) return;
    label.textContent = ' Extend +' + n + 'm' + (Number.isInteger(remaining) ? ' (' + remaining + ' left)' : '') + ' ';
}

function resetAlert() {
    let alert = document.getElementById("deployment-info");
    alert.innerHTML = '<div class="spinner-border text-primary" role="status"><span class="visually-hidden">Loading...</span></div>';
    alert.classList.remove("alert-danger");

    // Disable buttons while loading
    document.getElementById("create-chal").disabled = true;
    document.getElementById("extend-chal").disabled = true;
    document.getElementById("terminate-chal").disabled = true;
    const restartBtnReset = document.getElementById("restart-chal");
    if (restartBtnReset) restartBtnReset.disabled = true;

    return alert;
}

function enableButtons() {
    document.getElementById("create-chal").disabled = false;
    document.getElementById("extend-chal").disabled = extendExhausted;
    document.getElementById("terminate-chal").disabled = false;
    const restartBtnEnable = document.getElementById("restart-chal");
    if (restartBtnEnable) restartBtnEnable.disabled = false;
}

function notifyBoard() {
    // Tells board.js (challenge tiles coloring) to refresh instance states
    document.dispatchEvent(new CustomEvent('containers:changed'));
}

function toggleChallengeCreate() {
    const btn = document.getElementById("create-chal");
    if (btn) {
        btn.classList.remove('d-none');
    }
    notifyBoard();
}

function hideChallengeCreate() {
    const btn = document.getElementById("create-chal");
    if (btn) {
        btn.classList.add('d-none');
    }
}

function toggleChallengeUpdate() {
    const extendBtn = document.getElementById("extend-chal");
    const restartBtn = document.getElementById("restart-chal");
    const terminateBtn = document.getElementById("terminate-chal");
    if (extendBtn) extendBtn.classList.remove('d-none');
    if (restartBtn) restartBtn.classList.remove('d-none');
    if (terminateBtn) terminateBtn.classList.remove('d-none');
    notifyBoard();
}

function hideChallengeUpdate() {
    const extendBtn = document.getElementById("extend-chal");
    const restartBtn = document.getElementById("restart-chal");
    const terminateBtn = document.getElementById("terminate-chal");
    if (extendBtn) extendBtn.classList.add('d-none');
    if (restartBtn) restartBtn.classList.add('d-none');
    if (terminateBtn) terminateBtn.classList.add('d-none');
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

function createChallengeLinkElement(data, parent) {
    parent.innerHTML = "";

    let expires = document.createElement('span');
    expires.textContent = formatExpiry(data.expires_at);
    parent.append(expires, document.createElement('br'));

    if (data.connect == "tcp") {
        let codeElement = document.createElement('code');
        codeElement.textContent = 'nc ' + data.hostname + " " + data.port;
        parent.append(codeElement);
    } else {
        let link = document.createElement('a');
        link.href = 'http://' + data.hostname + ":" + data.port;
        link.textContent = 'http://' + data.hostname + ":" + data.port;
        link.target = '_blank';
        parent.append(link);
    }
}

function view_container_info(challenge_id, quiet) {
    // console.log("[Container] Fetching info for challenge", challenge_id);
    // quiet (the first look when the challenge opens): no loading indicator and
    // the Fetch button is there at once; the answer then replaces it if this
    // challenge already has an instance.
    let alert;
    if (quiet) {
        alert = document.getElementById("deployment-info");
        alert.textContent = "";
        alert.classList.remove("alert-danger");
        const createBtn = document.getElementById("create-chal");
        if (createBtn) {
            createBtn.classList.remove('d-none');
            createBtn.disabled = false;
        }
    } else {
        alert = resetAlert();
    }

    fetch("/api/v1/containers/info/" + challenge_id, {
        method: "GET",
        headers: {
            "Accept": "application/json",
            "CSRF-Token": init.csrfNonce
        }
    })
        .then(response => response.json())
        .then(data => {
            // console.log("[Container] Info response:", data);
            if (quiet && startPendingHere()) {
                return; // the player already pressed Fetch: its answer wins
            }
            alert.textContent = ""; // Remove spinner

            if (data.status == "not_found") {
                clearExpiryTicker();
                alert.textContent = "No active instance. Click 'Fetch Instance' to start.";
                hideChallengeUpdate();
                toggleChallengeCreate();
            } else if (data.status == "running" || data.status == "provisioning") {
                // Show connection info
                let expires = document.createElement('span');
                expires.id = "deployment-expiry";
                alert.append(expires, document.createElement('br'));
                attachExpiryTicker(challenge_id, data.expires_at, expires);

                // Display connection info based on type
                renderConnectionInfo(data.connection, alert);
                setExtendLabel(data.renew_minutes, data.renewals_left);
                hideChallengeCreate();
                toggleChallengeUpdate();
            } else {
                clearExpiryTicker();
                alert.textContent = data.error || "Unknown status";
                alert.classList.add("alert-danger");
                hideChallengeUpdate();
                toggleChallengeCreate();
            }
        })
        .catch(error => {
            console.error("[Container] Fetch error:", error);
            if (quiet && startPendingHere()) {
                return;
            }
            alert.textContent = "Error fetching container info.";
            alert.classList.add("alert-danger");
            toggleChallengeCreate();
        })
        .finally(function () {
            if (!(quiet && startPendingHere())) {
                enableButtons();
            }
        });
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

function showInstance(challenge_id, data, alert) {
    alert.textContent = "";
    if (data.error || !data.connection || !data.expires_at) {
        alert.textContent = data.error || "Invalid server response. Please try again.";
        alert.classList.add("alert-danger");
        toggleChallengeCreate();
        return;
    }
    let expires = document.createElement('span');
    expires.id = "deployment-expiry";
    alert.append(expires, document.createElement('br'));
    attachExpiryTicker(challenge_id, data.expires_at, expires);

    // Display connection info based on type
    renderConnectionInfo(data.connection, alert);
    setExtendLabel(data.renew_minutes, data.renewals_left);
    hideChallengeCreate();
    toggleChallengeUpdate();
}

// POST to url; on a "busy" answer wait in the queue and ask /request again.
function beginStart(challenge_id, url, fallbackMessage) {
    if (currentStart && currentStart.timer) {
        clearTimeout(currentStart.timer); // a wait for a challenge no longer on screen
    }
    const alert = resetAlert();
    const start = { alert: alert, timer: null };
    currentStart = start;
    const deadline = Date.now() + QUEUE_MAX_WAIT_MS;

    function done() {
        if (currentStart === start) {
            currentStart = null;
        }
    }

    function finish() {
        done();
        enableButtons();
    }

    function stillWanted() {
        // false once the challenge was closed or another start replaced this one
        if (currentStart !== start) {
            return false;
        }
        if (!alert.isConnected) {
            done();
            return false;
        }
        return true;
    }

    function attempt(attemptUrl) {
        fetch(attemptUrl, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "CSRF-Token": init.csrfNonce
            },
            body: JSON.stringify({ challenge_id: challenge_id })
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
                        hideChallengeUpdate();
                        hideChallengeCreate();
                        // A restart has already stopped the old instance:
                        // the queue continues with a plain start
                        start.timer = setTimeout(function () {
                            start.timer = null;
                            if (stillWanted()) {
                                attempt("/api/v1/containers/request");
                            }
                        }, delay);
                        return;
                    }
                    alert.textContent = "The platform is still busy starting other instances. " +
                        "Please try again in a minute.";
                    alert.classList.add("alert-danger");
                    toggleChallengeCreate();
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
                    toggleChallengeCreate();
                    finish();
                    return;
                }

                showInstance(challenge_id, data, alert);
                finish();
            })
            .catch(error => {
                console.error("[Container] Request error:", error);
                if (!stillWanted()) {
                    return;
                }
                alert.textContent = fallbackMessage;
                alert.classList.add("alert-danger");
                toggleChallengeCreate();
                finish();
            });
    }

    attempt(url);
}

function container_request(challenge_id) {
    if (startPendingHere()) {
        return;
    }
    beginStart(challenge_id, "/api/v1/containers/request", "Error requesting container.");
}

function container_renew(challenge_id) {
    let alert = resetAlert();

    fetch("/api/v1/containers/renew", {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "CSRF-Token": init.csrfNonce
        },
        body: JSON.stringify({ challenge_id: challenge_id })
    })
        .then(response => response.json())
        .then(data => {
            alert.textContent = ""; // Remove spinner
            if (data.error) {
                alert.textContent = data.error;
                alert.classList.add("alert-danger");
            } else {
                // Fetch updated info
                view_container_info(challenge_id);
            }
        })
        .catch(error => {
            alert.textContent = "Error renewing container.";
            alert.classList.add("alert-danger");
            console.error("Fetch error:", error);
        })
        .finally(enableButtons);
}

function container_stop(challenge_id) {
    let alert = resetAlert();

    fetch("/api/v1/containers/stop", {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "CSRF-Token": init.csrfNonce
        },
        body: JSON.stringify({ challenge_id: challenge_id })
    })
        .then(response => response.json())
        .then(data => {
            alert.textContent = ""; // Remove spinner
            if (data.error) {
                alert.textContent = data.error;
                alert.classList.add("alert-danger");
            } else {
                clearExpiryTicker();
                alert.textContent = "Instance terminated successfully.";
                hideChallengeUpdate();
                toggleChallengeCreate();
            }
        })
        .catch(error => {
            console.error("[Container] Stop error:", error);
            alert.textContent = "Error stopping container.";
            alert.classList.add("alert-danger");
        })
        .finally(enableButtons);
}

function container_restart(challenge_id) {
    if (startPendingHere()) {
        return;
    }
    beginStart(challenge_id, "/api/v1/containers/restart", "Error restarting container.");
}

// Initialize: Inject UI elements if template doesn't load
(function () {
    // console.log("[Container] Initializing - checking for template render");

    let checkCount = 0;
    const maxChecks = 20;

    function checkAndInject() {
        checkCount++;
        // console.log(`[Container] Check #${checkCount}: Looking for deployment-actions or challenge window`);

        // First check if our template loaded
        let deploymentDiv = document.querySelector('.deployment-actions');
        if (deploymentDiv) {
            const challengeId = deploymentDiv.getAttribute('data-challenge-id');
            if (challengeId) {
                // console.log("[Container] Template loaded! Challenge ID:", challengeId);
                view_container_info(parseInt(challengeId), true);
                return true;
            }
        }

        // If template didn't load, inject UI manually
        const challengeWindow = document.getElementById('challenge-window');
        const challengeBody = challengeWindow ? challengeWindow.querySelector('.modal-body') : null;

        if (challengeBody && !document.querySelector('.deployment-actions-injected')) {
            // console.log("[Container] Template NOT loaded, injecting UI manually");

            // Try multiple ways to get challenge ID
            let challengeId = null;

            // Method 1: From window.challenge
            if (window.challenge?.data?.id) {
                challengeId = window.challenge.data.id;
                // console.log("[Container] Got challenge ID from window.challenge:", challengeId);
            }

            // Method 2: From CTFd internal store
            if (!challengeId && window.CTFd?._internal?.challenge?.data?.id) {
                challengeId = window.CTFd._internal.challenge.data.id;
                // console.log("[Container] Got challenge ID from CTFd._internal:", challengeId);
            }

            // Method 3: From challenge-id input field
            if (!challengeId) {
                const challengeIdInput = document.getElementById('challenge-id');
                if (challengeIdInput) {
                    challengeId = parseInt(challengeIdInput.value);
                    // console.log("[Container] Got challenge ID from input field:", challengeId);
                }
            }

            // Method 4: From modal title or data attributes
            if (!challengeId && challengeWindow) {
                const titleElement = challengeWindow.querySelector('[data-challenge-id]');
                if (titleElement) {
                    challengeId = parseInt(titleElement.getAttribute('data-challenge-id'));
                    // console.log("[Container] Got challenge ID from data attribute:", challengeId);
                }
            }

            if (!challengeId) {
                console.warn("[Container] Cannot get challenge ID, available data:", {
                    'window.challenge': window.challenge,
                    'CTFd._internal.challenge': window.CTFd?._internal?.challenge,
                    'challenge-id input': document.getElementById('challenge-id')?.value
                });
                return false;
            }

            // console.log("[Container] Using challenge ID:", challengeId);

            // Only ever a number in the generated onclick handlers below
            challengeId = parseInt(challengeId, 10);
            if (!Number.isInteger(challengeId)) {
                return false;
            }

            // Create container UI
            const containerDiv = document.createElement('div');
            containerDiv.className = 'mb-3 text-center deployment-actions-injected';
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

            // Insert after challenge description
            const descSection = challengeBody.querySelector('.challenge-desc');
            if (descSection) {
                descSection.after(containerDiv);
                // console.log("[Container] UI injected, calling view_container_info");
                view_container_info(challengeId, true);
                return true;
            } else {
                challengeBody.insertBefore(containerDiv, challengeBody.firstChild);
                // console.log("[Container] UI injected at top, calling view_container_info");
                view_container_info(challengeId, true);
                return true;
            }
        }

        if (checkCount >= maxChecks) {
            console.error("[Container] Max checks reached, giving up");
            return true; // Stop checking
        }

        return false;
    }

    // Try immediately
    if (checkAndInject()) return;

    // Watch for changes
    const observer = new MutationObserver(function (mutations) {
        if (checkAndInject()) {
            observer.disconnect();
        }
    });

    observer.observe(document.body, {
        childList: true,
        subtree: true
    });

    // console.log("[Container] MutationObserver started");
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