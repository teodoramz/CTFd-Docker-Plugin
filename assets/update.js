CTFd.plugin.run((_CTFd) => {
    const $ = _CTFd.lib.$;
    const md = _CTFd.lib.markdown();
    
    // Disable flag modal popup for container challenges
    // Container challenges auto-generate flags based on flag_mode setting
    window.challenge = window.challenge || {};
    window.challenge.data = window.challenge.data || {};
    window.challenge.data.flags = [];
});

// Parse flag pattern and auto-fill hidden fields
function parseFlagPattern() {
    const pattern = document.getElementById('flag_pattern').value;
    const preview = document.getElementById('flag_pattern_preview');
    
    // Check for random pattern: <ran_N> where N is the length
    const randomMatch = pattern.match(/<ran_(\d+)>/);
    
    if (randomMatch) {
        // Random mode detected
        const randomLength = parseInt(randomMatch[1]);
        const parts = pattern.split(randomMatch[0]);
        
        document.getElementById('flag_mode').value = 'random';
        document.getElementById('flag_prefix').value = parts[0] || '';
        document.getElementById('flag_suffix').value = parts[1] || '';
        document.getElementById('random_flag_length').value = randomLength;
        
        // Generate preview
        const exampleRandom = 'x'.repeat(randomLength);
        setFlagPreview(preview, 'Random mode', `${parts[0] || ''}${exampleRandom}${parts[1] || ''}`, `${randomLength} random chars`);
        preview.style.color = '#17a2b8';
    } else {
        // Static mode
        document.getElementById('flag_mode').value = 'static';
        document.getElementById('flag_prefix').value = pattern;
        document.getElementById('flag_suffix').value = '';
        document.getElementById('random_flag_length').value = 0;
        
        setFlagPreview(preview, 'Static mode', pattern, 'same for all teams');
        preview.style.color = '#28a745';
    }
}

// Add event listener for flag pattern input
document.addEventListener('DOMContentLoaded', function() {
    const flagPatternInput = document.getElementById('flag_pattern');
    if (flagPatternInput) {
        flagPatternInput.addEventListener('input', parseFlagPattern);
        // Parse initial value after it's been set
        setTimeout(parseFlagPattern, 100);
    }
});

// Toggle between standard and dynamic scoring
document.getElementById('scoring_type').addEventListener('change', function() {
    const scoringType = this.value;
    const standardSection = document.getElementById('standard-scoring');
    const dynamicSection = document.getElementById('dynamic-scoring');
    
    if (scoringType === 'standard') {
        standardSection.style.display = 'block';
        dynamicSection.style.display = 'none';
        
        // Set required on standard fields
        document.getElementById('standard_value').required = true;
        document.getElementById('dynamic_initial').required = false;
        document.getElementById('dynamic_decay').required = false;
        document.getElementById('dynamic_minimum').required = false;
        
        // Disable dynamic fields so they won't be submitted
        document.getElementById('dynamic_initial').disabled = true;
        document.getElementById('dynamic_decay').disabled = true;
        document.getElementById('dynamic_minimum').disabled = true;
        document.getElementById('decay_function').disabled = true;
        
        // Enable standard field
        document.getElementById('standard_value').disabled = false;
    } else {
        standardSection.style.display = 'none';
        dynamicSection.style.display = 'block';
        
        // Set required on dynamic fields
        document.getElementById('standard_value').required = false;
        document.getElementById('dynamic_initial').required = true;
        document.getElementById('dynamic_decay').required = true;
        document.getElementById('dynamic_minimum').required = true;
        
        // Disable standard field so it won't be submitted
        document.getElementById('standard_value').disabled = true;
        
        // Enable dynamic fields
        document.getElementById('dynamic_initial').disabled = false;
        document.getElementById('dynamic_decay').disabled = false;
        document.getElementById('dynamic_minimum').disabled = false;
        document.getElementById('decay_function').disabled = false;
    }
});

loadLifetimeDefaults();

// Load Docker images
var containerImage = document.getElementById("container-image");
var containerImageDefault = document.getElementById("container-image-default");

fetch("/admin/containers/api/images", {
    method: "GET",
    headers: {
        "Accept": "application/json",
        "CSRF-Token": init.csrfNonce
    }
})
.then(response => response.json())
.then(data => {
    if (data.error) {
        containerImageDefault.textContent = data.error;
    } else {
        for (var i = 0; i < data.images.length; i++) {
            var opt = document.createElement("option");
            opt.value = data.images[i];
            opt.textContent = data.images[i];
            containerImage.appendChild(opt);
        }
        containerImageDefault.textContent = "Choose an image...";
        containerImage.removeAttribute("disabled");
        
        // Set selected image from challenge data
        if (typeof container_image_selected !== 'undefined') {
            containerImage.value = container_image_selected;
        }
    }
})
.catch(error => {
    console.error("Error loading images:", error);
    containerImageDefault.textContent = "Error loading images";
});

// Set connection type value from challenge data
var connectType = document.getElementById("connect-type");
if (connectType && typeof container_connection_type_selected !== 'undefined') {
    connectType.value = container_connection_type_selected;
}

// ============================================================================
// SECURITY & CAPABILITIES LOGIC
// ============================================================================
whenReady(function () {
    const dropAllCapsUI = document.getElementById('ui_drop_all_caps');
    const noNewPrivsUI = document.getElementById('ui_no_new_privileges');
    const dropAllCapsHidden = document.getElementById('drop_all_caps_hidden');
    const noNewPrivsHidden = document.getElementById('no_new_privileges_hidden');
    const capabilitiesHidden = document.getElementById('capabilities_hidden');
    const capCheckboxes = document.querySelectorAll('.cap-checkbox');

    // This is the edit form: the hidden fields hold the saved values (rendered
    // by the server), so the checkboxes follow them. Never pre-fill defaults
    // here: that would overwrite the saved capabilities on every edit.
    if (dropAllCapsUI && dropAllCapsHidden) {
        dropAllCapsUI.checked = dropAllCapsHidden.value !== 'false';
    }
    if (noNewPrivsUI && noNewPrivsHidden) {
        noNewPrivsUI.checked = noNewPrivsHidden.value !== 'false';
    }
    if (capabilitiesHidden) {
        const savedCaps = capabilitiesHidden.value.split(',').map(c => c.trim().toUpperCase()).filter(c => c);
        capCheckboxes.forEach(cb => {
            cb.checked = savedCaps.includes(cb.value);
        });
    }

    if (dropAllCapsUI) {
        dropAllCapsUI.addEventListener('change', (e) => { 
            dropAllCapsHidden.value = e.target.checked ? "true" : "false"; 
        });
    }
    
    if (noNewPrivsUI) {
        noNewPrivsUI.addEventListener('change', (e) => { 
            noNewPrivsHidden.value = e.target.checked ? "true" : "false"; 
        });
    }

    // Read-only root filesystem: the hidden field is what the form submits
    const readOnlyUI = document.getElementById('ui_read_only_rootfs');
    const readOnlyHidden = document.getElementById('read_only_rootfs_hidden');
    if (readOnlyUI && readOnlyHidden) {
        readOnlyUI.checked = readOnlyHidden.value === 'true';
        readOnlyUI.addEventListener('change', (e) => {
            readOnlyHidden.value = e.target.checked ? "true" : "false";
        });
    }

    capCheckboxes.forEach(cb => {
        cb.addEventListener('change', function() {
            const selected = Array.from(capCheckboxes).filter(i => i.checked).map(i => i.value);
            if (capabilitiesHidden) {
                capabilitiesHidden.value = selected.join(',');
            }
        });
    });
});

// Build "✓ <label>: <code>example</code> (note)" without innerHTML:
// the pattern is admin input and must not be parsed as HTML.
function setFlagPreview(preview, label, example, note) {
    preview.textContent = '';
    preview.appendChild(document.createTextNode('✓ ' + label + ': '));
    const code = document.createElement('code');
    code.textContent = example;
    preview.appendChild(code);
    preview.appendChild(document.createTextNode(' (' + note + ')'));
}

// Lifetime fields: show the global value the challenge falls back to when
// the field is left empty (Admin > Containers > Settings)
function loadLifetimeDefaults() {
    const inputs = document.querySelectorAll('.lifetime-input[data-global-key]');
    if (!inputs.length) return;
    fetch("/admin/containers/api/config", {
        method: "GET",
        headers: { "Accept": "application/json", "CSRF-Token": init.csrfNonce }
    })
    .then(response => response.ok ? response.json() : Promise.reject(response.status))
    .then(data => {
        const config = (data && data.config) || {};
        inputs.forEach(input => {
            const value = config[input.dataset.globalKey];
            if (value !== undefined && value !== null && value !== '') {
                input.placeholder = 'global: ' + value;
            }
        });
    })
    .catch(() => { /* keep the generic placeholder */ });
}

// Run fn once the DOM is ready, also when this script is loaded after the
// page (the admin "create challenge" page fetches it with $.getScript, after
// DOMContentLoaded has already fired)
function whenReady(fn) {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', fn);
    } else {
        fn();
    }
}
