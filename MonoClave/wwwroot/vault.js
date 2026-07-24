(() => {
let isSetupMode = false;
let derivedKey = null;
let currentVaultId = "";
let isEditModeActive = false;
let logoutTimer;
let countdownInterval;
const TIMEOUT_DURATION = 5 * 60 * 1000; // 5 Minutes
let isTwoFAEnabled = false;
let twoFASuccessCallback = null;

function smartEnter(event, callback) {
    if (event.key === "Enter") {
        event.preventDefault();
        callback();
    }
}

const show = id => document.getElementById(id)?.classList.remove('hidden');
const hide = id => document.getElementById(id)?.classList.add('hidden');

// FIX: Generic fetch helper — body always goes in the request body, never the URL
async function apiFetch(path, method = 'GET', body = null) {
    const options = { 
        method, 
        headers: {},
        credentials: 'include' 
    };
    if (body) {
        options.headers['Content-Type'] = 'application/json';
        options.body = JSON.stringify(body);
    }
    return fetch(path, options);
}

function toggleMode() {
    isSetupMode = !isSetupMode;
    document.getElementById('auth-title').innerText  = isSetupMode ? "Initialize Vault" : "MonoClave Login";
    document.getElementById('auth-btn').innerText    = isSetupMode ? "Create & Lock"    : "Unlock Vault";
    document.getElementById('toggle-text').innerText = isSetupMode ? "Already have one?" : "First time?";
    document.getElementById('toggle-link').innerText = isSetupMode ? "Login here"        : "Create Vault";
    isSetupMode ? show('twofa-setup-toggle') : hide('twofa-setup-toggle');
    document.getElementById('auth-msg').innerText    = "";

    hide('twofa-panel');
    hide('twofa-login-container');
    show('login-fields');
}

function generateSecurePassword() {
    const length = parseInt(document.getElementById('pass-length').value, 10);
    const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+";
    const randomBytes = new Uint8Array(length * 2); // extra bytes to handle rejection sampling
    crypto.getRandomValues(randomBytes);

    let result = "";
    for (let i = 0; i < randomBytes.length && result.length < length; i++) {
        // Reject bytes that would introduce modulo bias
        const max = 256 - (256 % charset.length);
        if (randomBytes[i] < max) {
            result += charset[randomBytes[i] % charset.length];
        }
    }
    // Fallback: if we somehow didn't get enough (extremely rare), recurse
    if (result.length < length) return generateSecurePassword();

    const passInput = document.getElementById('service-pass');
    passInput.value = result;
    passInput.type = 'text';
    document.getElementById('toggle-visibility').innerText = 'Hide';
}

async function getAuthHash(password, saltHex) {
    const salt = new Uint8Array(saltHex.match(/.{1,2}/g).map(b => parseInt(b, 16)));
    const hashResult = await hashwasm.argon2id({
        password, salt, parallelism: 1, iterations: 4,
        memorySize: 262144, hashLength: 32, outputType: 'binary',
    });
    const hashBase64 = btoa(String.fromCharCode(...new Uint8Array(hashResult)));
    hashResult.fill(0);
    return hashBase64;
}

async function deriveKeyFromPassword(password, saltHex) {
    const salt = new Uint8Array(saltHex.match(/.{1,2}/g).map(b => parseInt(b, 16)));
    const hashResult = await hashwasm.argon2id({
        password: password,
        salt: salt,
        parallelism: 1,
        iterations: 4,
        memorySize: 262144,
        hashLength: 32,
        outputType: 'binary',
    });
    const key = await crypto.subtle.importKey(
        "raw", hashResult, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]
    );
    hashResult.fill(0);
    return key;
}

async function handleAuth() {
    const passField    = document.getElementById('master-pass');
    const errorDisplay = document.getElementById('auth-error');
    const vaultId      = document.getElementById('vault-id').value.trim();
    const pass         = passField.value;

    if (!vaultId || !pass) {
        if (errorDisplay) errorDisplay.innerText = "Please enter both Vault Name and Password.";
        return;
    }
    if (errorDisplay) errorDisplay.innerText = "";

    try {
        let authSalt, encSalt;

        if (isSetupMode) {
            const b1 = crypto.getRandomValues(new Uint8Array(16));
            const b2 = crypto.getRandomValues(new Uint8Array(16));
            authSalt = Array.from(b1).map(b => b.toString(16).padStart(2, '0')).join('');
            encSalt  = Array.from(b2).map(b => b.toString(16).padStart(2, '0')).join('');
        } else {
            const saltResp = await fetch(`/api/vault/get-salt?vaultId=${encodeURIComponent(vaultId)}`);
            const saltData = saltResp.ok ? await saltResp.json() : { salt: "0".repeat(32), encryptionSalt: "0".repeat(32) };
            authSalt = saltData.salt;
            encSalt  = saltData.encryptionSalt;
        }

        const authHashBase64 = await getAuthHash(pass, authSalt);
        const newDerivedKey  = await deriveKeyFromPassword(pass, encSalt);

        passField.value = "";
        document.getElementById('search-entries').value = '';

        const response = await apiFetch(
            isSetupMode ? '/api/vault/setup' : '/api/vault/login',
            'POST',
            { vaultId, authHash: authHashBase64, salt: authSalt, encryptionSalt: encSalt }
        );

        if (response.ok) {
            derivedKey     = newDerivedKey;
            currentVaultId = vaultId;
            if (isSetupMode && document.getElementById('enable-2fa')?.checked) {
                hide('login-fields');
                await setup2FA(() => showVault());
            } else {
                showVault();
            }
        } else if (!isSetupMode && response.status === 428) {
            derivedKey     = newDerivedKey;
            currentVaultId = vaultId;
            hide('login-fields');
            show('twofa-login-container');
            document.getElementById('auth-msg').innerText = "Enter your 2FA code.";
        } else {
            derivedKey = null;
            if (response.status === 429) {
                const data = await response.json();
                if (errorDisplay) errorDisplay.innerText =
                    `Account Locked: ${data.secondsRemaining} seconds remaining`;
            } else {
                if (errorDisplay) {
                    errorDisplay.innerText = "Access Denied: Invalid Vault Name or Password.";
                    setTimeout(() => {
                        if (errorDisplay.innerText.startsWith("Access Denied"))
                            errorDisplay.innerText = "";
                    }, 4000);
                }
            }
        }
    } catch (e) {
        derivedKey = null;
        console.error("Auth error", e);
        if (errorDisplay) errorDisplay.innerText = "Connection error. Is the server running?";
    }
}

function wipeSensitiveData() {
    derivedKey = null;
    currentVaultId = "";
}

function showVault() {
    document.getElementById('auth-section').classList.add('hidden');
    document.getElementById('vault-section').classList.remove('hidden');
    document.getElementById('active-vault-title').innerText = `Vault: ${currentVaultId}`;
    resetLogoutTimer();
    loadEntries();
    setActiveTab('tab-entries');
}

function resetLogoutTimer() {
    if (document.getElementById('vault-section').classList.contains('hidden')) return;

    clearTimeout(logoutTimer);
    clearInterval(countdownInterval);

    const endTime = Date.now() + TIMEOUT_DURATION;
    logoutTimer = setTimeout(logout, TIMEOUT_DURATION);

    updateTimerDisplay(endTime);
    countdownInterval = setInterval(() => updateTimerDisplay(endTime), 1000);
}

function updateTimerDisplay(endTime) {
    const display = document.getElementById('time-left');
    if (!display) return;
    const remaining = Math.max(0, endTime - Date.now());
    const minutes = Math.floor(remaining / 60000);
    const seconds = Math.floor((remaining % 60000) / 1000);
    display.innerText = `${minutes.toString().padStart(2, '0')}:${seconds.toString().padStart(2, '0')}`;
}

async function logout() {
    clearTimeout(logoutTimer);
    clearInterval(countdownInterval);
    try {
        await fetch('/api/vault/logout', { 
            method: 'POST',
            credentials: 'include'
        });
    } catch (e) {
        console.warn("Logout request failed, clearing session locally.", e);
    } finally {
        wipeSensitiveData();
        location.reload();
    }
}

// --- 2FA Actions ---

async function setup2FA(onSuccess) {
    const response = await apiFetch(
        `/api/vault/2fa/setup`,
        'POST'
    );
    if (!response.ok) { alert("Failed to set up 2FA."); return; }

    const { secret } = await response.json();
    const totpUri = `otpauth://totp/MonoClave:${currentVaultId}?secret=${secret}&issuer=MonoClave`;

    QRCode.toCanvas(document.getElementById('twofa-panel-qr'), totpUri, { width: 150 });
    document.getElementById('twofa-panel-code').value = "";
    document.getElementById('twofa-panel-status').innerText = "";

    hide('auth-section');
    hide('vault-section');
    show('twofa-panel');

    twoFASuccessCallback = () => {
        hide('twofa-panel');
        if (currentVaultId && document.getElementById('vault-section')) {
            show('vault-section');
        } else {
            show('auth-section');
        }
        onSuccess?.();
    };
}

async function confirm2FA() {
    const code = document.getElementById('twofa-panel-code').value;
    const status = document.getElementById('twofa-panel-status');

    // Clear immediately on submission
    document.getElementById('twofa-panel-code').value = "";

    const response = await apiFetch('/api/vault/2fa/verify', 'POST', code);

    if (response.ok) {
        isTwoFAEnabled = true;
        status.innerText = "✓ 2FA enabled!";
        document.getElementById('twofa-panel-code').value = "";
        hide('twofa-panel');
        twoFASuccessCallback?.();
        twoFASuccessCallback = null;
    } else {
        status.innerText = "Invalid code — try again.";
    }
}

async function loadEntries() {
    try {
        const response = await fetch('/api/vault/list', {
        credentials: 'include'
    });
        if (!response.ok) throw new Error(`Server responded ${response.status}`);

        const data = await response.json();
        const list = document.getElementById('password-list');
        list.innerHTML = "";

        for (const item of data) {  
            const decService = await decryptField(item.encryptedServiceName, item.serviceNameIV, derivedKey);
            const decUser = await decryptField(item.encryptedUsername, item.usernameIV, derivedKey);
            const decUrl  = await decryptField(item.encryptedUrl, item.urlIV, derivedKey);
            const row = document.createElement('tr');
            row.id = `row-${item.id}`;
            row.dataset.search = `${decService} ${decUser} ${decUrl}`.toLowerCase();

            const createCell = (text) => {
                const td = document.createElement('td');
                td.textContent = text || '';
                return td;
            };

            if (isEditModeActive) {
                // FIX: Build edit inputs with DOM methods — no innerHTML
                const makeEditCell = (inputId, value, type = 'text') => {
                    const td = document.createElement('td');
                    const input = document.createElement('input');
                    input.type = type;
                    input.id = inputId;
                    input.value = value || '';
                    td.appendChild(input);
                    return td;
                };

                row.appendChild(makeEditCell(`edit-s-${item.id}`, decService));
                row.appendChild(makeEditCell(`edit-u-${item.id}`, decUser));
                row.appendChild(makeEditCell(`edit-l-${item.id}`, decUrl, 'url'));

                const passTd = document.createElement('td');
                const passInput = document.createElement('input');
                passInput.type = 'password';
                passInput.id = `edit-p-${item.id}`;
                passInput.placeholder = 'New password (leave blank to keep)';
                passTd.appendChild(passInput);
                row.appendChild(passTd);

                const actionTd = document.createElement('td');
                const saveBtn = document.createElement('button');
                saveBtn.textContent = 'Save';
                saveBtn.addEventListener('click', () => saveEdit(item.id));
                const delBtn = document.createElement('button');
                delBtn.textContent = 'Delete';
                delBtn.className = 'danger-btn';
                delBtn.style.marginLeft = '4px';
                delBtn.addEventListener('click', () => deleteEntry(item.id));
                actionTd.appendChild(saveBtn);
                actionTd.appendChild(delBtn);
                row.appendChild(actionTd);
            } else {
                row.appendChild(createCell(decService));
                row.appendChild(createCell(decUser));

                const urlTd = document.createElement('td');
                const cleanUrl = (decUrl || '').trim();

                if (cleanUrl) {
                    const link = document.createElement('a');
                    link.href = decUrl;
                    link.textContent = decUrl;
                    urlTd.appendChild(link);
                } else {
                    urlTd.textContent = '';
                }
                row.appendChild(urlTd);

                const passTd = document.createElement('td');
                passTd.id = `cell-${item.id}`;
                passTd.textContent = '••••••••';
                passTd.style.color = '#888';
                row.appendChild(passTd);

                const actionTd = document.createElement('td');
                const viewBtn = document.createElement('button');
                viewBtn.className = 'btn-view';
                viewBtn.id = `btn-${item.id}`;
                viewBtn.textContent = 'Show';
                viewBtn.addEventListener('click', () =>
                    decryptAndShow(item.encryptedPassword, item.iv, `cell-${item.id}`, `btn-${item.id}`, '••••••••')
                );
                actionTd.appendChild(viewBtn);
                row.appendChild(actionTd);
            }

            list.appendChild(row);
        }
    } catch (e) {
        console.error("Failed to load entries:", e);
        const list = document.getElementById('password-list');
        if (list) {
            list.innerHTML = "";
            const row = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 5;
            td.textContent = "Failed to load entries. Please refresh.";
            td.style.color = "#ff4d4d";
            row.appendChild(td);
            list.appendChild(row);
        }
    }
}

function toggleEditMode() {
    isEditModeActive = !isEditModeActive;
    const btn = document.getElementById('edit-entries-btn');
    btn.innerText = isEditModeActive ? "Finish Editing" : "Edit Entries";
    btn.style.background = isEditModeActive ? "#28a745" : "#f39c12";
    loadEntries();
}

async function saveEdit(id) {
    const sInput = document.getElementById(`edit-s-${id}`);
    const uInput = document.getElementById(`edit-u-${id}`);
    const lInput = document.getElementById(`edit-l-${id}`);
    const pInput = document.getElementById(`edit-p-${id}`);

    const encService = await encryptField(sInput.value, derivedKey);
    const encUser = await encryptField(uInput.value, derivedKey);
    const encUrl = await encryptField(lInput.value, derivedKey);

    const update = {
        serviceName: "__ENTRY__",
        encryptedServiceName: encService.data,
        serviceNameIV: encService.iv,
        encryptedUsername: encUser.data,
        usernameIV: encUser.iv,
        encryptedUrl: encUrl.data,
        urlIV: encUrl.iv,
        vaultId: currentVaultId,
    };

    if (pInput.value) {
        const iv = window.crypto.getRandomValues(new Uint8Array(12));
        const encrypted = await crypto.subtle.encrypt(
            { name: "AES-GCM", iv },
            derivedKey,
            new TextEncoder().encode(pInput.value)
        );
        update.encryptedPassword = btoa(String.fromCharCode(...new Uint8Array(encrypted)));
        update.iv = btoa(String.fromCharCode(...iv));
        pInput.value = "";
    }

    const res = await fetch(`/api/vault/update/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(update)
    });

    if (res.ok) {
        pInput.placeholder = "Saved!";
        const row = document.getElementById(`row-${id}`);
        const originalBg = row.style.backgroundColor;
        row.style.backgroundColor = "#1e3a1e";
        setTimeout(() => { row.style.backgroundColor = originalBg; }, 1000);
    } else {
        alert("Failed to save.");
    }
}

async function decryptAndShow(encryptedBase64, ivBase64, cellId, btnId, bullets) {
    const btn = document.getElementById(btnId);
    const targetCell = document.getElementById(cellId);

    if (btn.innerText === "Hide") {
        targetCell.innerText = bullets;
        targetCell.style.color = "#888";
        btn.innerText = "Show";
        return;
    }

    try {
        const encryptedData = Uint8Array.from(atob(encryptedBase64), c => c.charCodeAt(0));
        const iv = Uint8Array.from(atob(ivBase64), c => c.charCodeAt(0));
        const decryptedBuffer = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, derivedKey, encryptedData);

        targetCell.innerText = new TextDecoder().decode(decryptedBuffer);
        targetCell.style.color = "#007bff";
        btn.innerText = "Hide";
    } catch (e) {
        alert("Decryption failed.");
    }
}

async function addEntry() {
    const serviceName = document.getElementById('service-name').value.trim();
    const username = document.getElementById('service-username').value.trim();
    const password = document.getElementById('service-pass').value.trim();
    let url = document.getElementById('service-url').value.trim();

    if (url) {
        // Automatically fix missing protocol for the user
        if (!url.startsWith('http://') && !url.startsWith('https://')) {
            url = 'https://' + url;
        }

        if (!url.includes('.')) {
            alert("Please enter a valid URL (e.g., google.com)");
            return;
        }
        try {
            new URL(url);
        } catch (e) {
            alert("Invalid URL format.");
            return;
        }
    }
    // ----------------------------

    if (!serviceName || !password) {
        alert("Service Name and Password are required.");
        return;
    }
    
    const encService = await encryptField(serviceName, derivedKey);
    // Use your helper to encrypt these fields
    const encPass = await encryptField(password, derivedKey);
    const encUser = await encryptField(username, derivedKey);
    const encUrl  = await encryptField(url, derivedKey);
    //const encService = await encryptField(sF.value, derivedKey);
    const res = await apiFetch('/api/vault/save', 'POST', {
        vaultId: currentVaultId,
        serviceName: serviceName,
        encryptedServiceName: encService.data,  // add
        serviceNameIV: encService.iv,
        encryptedUsername: encUser.data,
        usernameIV: encUser.iv,
        encryptedUrl: encUrl.data,
        urlIV: encUrl.iv,
        encryptedPassword: encPass.data,
        iv: encPass.iv
    });

    if (res.ok){
    document.getElementById('service-name').value = "";
    document.getElementById('service-username').value = "";
    document.getElementById('service-url').value = "";
    document.getElementById('service-pass').value = "";
    }
    else{
        alert("Failed to save entry")
    }

    loadEntries();
}

async function deleteEntry(id) {
    if (!confirm("Are you sure you want to delete this specific entry?")) return;

    try {
        const response = await fetch(`/api/vault/delete/${id}`, {
            method: 'DELETE',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ vaultId: currentVaultId })
        });

        if (response.ok) {
            const row = document.getElementById(`row-${id}`);
            if (row) row.remove();
        } else {
            alert("Failed to delete entry.");
        }
    } catch (e) {
        console.error("Delete error", e);
    }
}

async function deleteAllEntries() {
    if (!confirm("PERMANENTLY delete ALL entries?")) return;
    await fetch(`/api/vault/delete-all`, {
        method: 'DELETE',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vaultId: currentVaultId })
    });
    loadEntries();
}

function togglePasswordVisibility() {
    const passInput = document.getElementById('service-pass');
    const toggleBtn = document.getElementById('toggle-visibility');

    if (passInput.type === 'password') {
        passInput.type = 'text';
        toggleBtn.innerText = 'Hide';
    } else {
        passInput.type = 'password';
        toggleBtn.innerText = 'Show';
    }
}

async function submitLogin2FA() {
    const code = document.getElementById('login-2fa-code').value;
    const msg = document.getElementById('login-2fa-msg');

    if (!code) { msg.innerText = "Enter the 6-digit code"; return; }

    document.getElementById('login-2fa-code').value = "";

    try {
        const response = await apiFetch('/api/vault/2fa/complete', 'POST', code);

        if (response.ok) {
            msg.innerText = "2FA verified!";
            showVault();
        } else {
            const data = await response.json().catch(() => null);

            if (response.status === 429 || data?.forceReauth) {
                wipeSensitiveData();
                alert("Too many 2FA attempts. Please log in again.");
                location.reload();
                return;
            }

            const remaining = data?.attemptsRemaining;
            msg.innerText = remaining !== undefined
                ? `Invalid code. ${remaining} attempt${remaining === 1 ? '' : 's'} remaining.`
                : "Invalid 2FA code, try again.";
        }
    } catch (e) {
        msg.innerText = "Server connection failed.";
        console.error(e);
    }
}

async function deleteVault() {
    const verified = await requirePasswordConfirmation(
        "Confirm Account Deletion",
        `You are about to permanently delete vault "${currentVaultId}". This cannot be undone.`
    );
    if (!verified) return;

    if (!confirm("FINAL WARNING: All data will be wiped immediately. Are you absolutely sure?")) return;

    try {
        const response = await fetch(`/api/vault/delete-vault`, {
            method: 'DELETE',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ vaultId: currentVaultId })
        });

        if (response.ok) {
            alert("Vault destroyed successfully.");
            wipeSensitiveData();
            location.reload();
        } else {
            const err = await response.json();
            alert("Error: " + (err.message || "Could not delete vault."));
        }
    } catch (e) {
        console.error("Delete vault failed", e);
        alert("Connection error. Vault may not have been deleted.");
    }
}

async function fetchCurrent2FAStatus() {
    try {
        const res = await fetch(`/api/vault/2fa/status`, {
            credentials: 'include'
        });
        const data = await res.json();
        isTwoFAEnabled = !!data.enabled;
        document.getElementById('settings-enable-2fa').checked = !!data.enabled;
    } catch (e) {
        console.error("Could not fetch 2FA status", e);
    }
}

function showVaultContent() {
    document.getElementById('vault-entries').classList.remove('hidden');
    document.getElementById('vault-settings').classList.add('hidden');
    setActiveTab('tab-entries');
}

function openSettings() {
    fetchCurrent2FAStatus();
    document.getElementById('vault-entries').classList.add('hidden');
    document.getElementById('vault-settings').classList.remove('hidden');
    setActiveTab('tab-settings');
}

async function save2FASetting() {
    const desiredEnable = document.getElementById('settings-enable-2fa').checked;    

    if (!desiredEnable && isTwoFAEnabled) {
        // FIX: vaultId in POST body
        await apiFetch(`/api/vault/2fa/disable`, 'POST', { vaultId: currentVaultId });
        isTwoFAEnabled = false;
        alert("2FA has been disabled.");
        return;
    }

    if (desiredEnable && !isTwoFAEnabled) {
        await setup2FA(() => { alert("2FA enabled successfully!"); });
        return;
    }

    alert("No changes to 2-Factor Authentication.");
}
async function encryptField(plaintext, key) {
    if (!plaintext) return { data: null, iv: null };

    // Uses the same secure IV generation as your password logic
    const iv = crypto.getRandomValues(new Uint8Array(12));

    // Uses the same AES-GCM encryption as your password logic
    const encrypted = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        new TextEncoder().encode(plaintext)
    );

    // Returns the same Base64 format your backend expects
    return {
        data: btoa(String.fromCharCode(...new Uint8Array(encrypted))),
        iv: btoa(String.fromCharCode(...iv))
    };
}
async function decryptField(encryptedBase64, ivBase64, key) {
    if (!encryptedBase64 || !ivBase64) return "";
    
    try {
        const encryptedData = Uint8Array.from(atob(encryptedBase64), c => c.charCodeAt(0));
        const iv = Uint8Array.from(atob(ivBase64), c => c.charCodeAt(0));

        const decryptedBuffer = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv }, 
            key, 
            encryptedData
        );

        return new TextDecoder().decode(decryptedBuffer);
    } catch (e) {
        return "[Decryption Error]";
    }
}

function requirePasswordConfirmation(title, subtitle) {
    return new Promise(resolve => {
        const modal    = document.getElementById('confirm-pass-modal');
        const input    = document.getElementById('modal-pass-input');
        const errorEl  = document.getElementById('modal-error');

        document.getElementById('modal-title').innerText    = title;
        document.getElementById('modal-subtitle').innerText = subtitle || '';
        input.value    = '';
        errorEl.innerText = '';
        modal.classList.remove('hidden');
        input.focus();

        const cleanup = () => {
            modal.classList.add('hidden');
            input.value = '';
            errorEl.innerText = '';
            confirmBtn.removeEventListener('click', onConfirm);
            cancelBtn.removeEventListener('click', onCancel);
            input.removeEventListener('keydown', onEnter);
        };

        const confirmBtn = document.getElementById('modal-confirm-btn');
        const cancelBtn  = document.getElementById('modal-cancel-btn');

        const onCancel = () => { cleanup(); resolve(null); };

        const onConfirm = async () => {
            const password = input.value;
            if (!password) { errorEl.innerText = 'Please enter your password.'; return; }

            confirmBtn.disabled = true;
            confirmBtn.innerText = 'Verifying…';
            errorEl.innerText = '';

            try {
                const { valid } = await verifyCurrentPassword(password);
                if (valid) {
                    cleanup();
                    resolve(password);
                } else {
                    errorEl.innerText = 'Incorrect password.';
                    input.value = '';
                    input.focus();
                }
            } catch (e) {
                errorEl.innerText = e.message;
                input.value = '';
            } finally {
                confirmBtn.disabled = false;
                confirmBtn.innerText = 'Confirm';
            }
        };

        const onEnter = e => { if (e.key === 'Enter') { e.preventDefault(); onConfirm(); } };

        confirmBtn.addEventListener('click', onConfirm);
        cancelBtn.addEventListener('click', onCancel);
        input.addEventListener('keydown', onEnter);
    });
}

async function verifyCurrentPassword(password) {
    const saltRes = await fetch(
        `/api/vault/get-salt?vaultId=${encodeURIComponent(currentVaultId)}`
    );
    if (!saltRes.ok) throw new Error("Could not fetch salt.");
    const { salt, encryptionSalt } = await saltRes.json();

    const authHash = await getAuthHash(password, salt);

    const res = await apiFetch('/api/vault/verify-password', 'POST', {
        vaultId: currentVaultId,
        authHash
    });

    if (res.ok) return { valid: true, salt, encryptionSalt };
    if (res.status === 429) {
        const data = await res.json();
        throw new Error(`Account locked. Try again in ${data.secondsRemaining}s.`);
    }
    return { valid: false };
}

async function changePassword() {
    const newPass     = document.getElementById('new-master-pass').value;
    const confirmPass = document.getElementById('confirm-master-pass').value;
    const msg         = document.getElementById('change-password-msg');

    if (!newPass || !confirmPass) {
        msg.innerText = "Please fill in both fields."; return;
    }
    if (newPass !== confirmPass) {
        msg.innerText = "New passwords do not match."; return;
    }

    const verified = await requirePasswordConfirmation(
        "Confirm Current Password",
        "Enter your current master password to proceed."
    );
    if (!verified) return; // user cancelled

    if (verified === newPass) {
        msg.innerText = "New password must differ from current password."; return;
    }

    msg.innerText = "Re-encrypting vault… please wait.";

    try {
        // 1. Generate fresh salts
        const newAuthSaltBytes = crypto.getRandomValues(new Uint8Array(16));
        const newEncSaltBytes  = crypto.getRandomValues(new Uint8Array(16));
        const toHex = bytes => Array.from(bytes).map(b => b.toString(16).padStart(2,'0')).join('');
        const newAuthSalt = toHex(newAuthSaltBytes);
        const newEncSalt  = toHex(newEncSaltBytes);

        // 2. Derive new auth hash and encryption key
        const newAuthHash = await getAuthHash(newPass, newAuthSalt);
        const newKey      = await deriveKeyFromPassword(newPass, newEncSalt);

        // 3. Fetch all current entries and re-encrypt them with the new key
        const listRes = await fetch('/api/vault/list', { credentials: 'include' });
        if (!listRes.ok) throw new Error("Failed to fetch entries.");
        const entries = await listRes.json();

        const reEncryptedEntries = await Promise.all(entries.map(async item => {
            // Decrypt each field with the OLD key
            const plainService  = await decryptField(item.encryptedServiceName, item.serviceNameIV, derivedKey);
            const plainUsername = await decryptField(item.encryptedUsername,    item.usernameIV,    derivedKey);
            const plainUrl      = await decryptField(item.encryptedUrl,         item.urlIV,         derivedKey);

            const iv = Uint8Array.from(atob(item.iv), c => c.charCodeAt(0));
            const encData = Uint8Array.from(atob(item.encryptedPassword), c => c.charCodeAt(0));
            const plainPassBuffer = await crypto.subtle.decrypt(
                { name: "AES-GCM", iv }, derivedKey, encData
            );
            const plainPass = new TextDecoder().decode(plainPassBuffer);

            // Re-encrypt everything with the NEW key
            const encService  = await encryptField(plainService,  newKey);
            const encUsername = await encryptField(plainUsername,  newKey);
            const encUrl      = await encryptField(plainUrl,       newKey);
            const encPass     = await encryptField(plainPass,      newKey);

            return {
                id:                   item.id,
                encryptedServiceName: encService.data,
                serviceNameIV:        encService.iv,
                encryptedUsername:    encUsername.data,
                usernameIV:           encUsername.iv,
                encryptedUrl:         encUrl.data,
                urlIV:                encUrl.iv,
                encryptedPassword:    encPass.data,
                iv:                   encPass.iv,
            };
        }));

        // 4. Send everything to the server atomically
        const res = await apiFetch('/api/vault/change-password', 'POST', {
            newAuthHash:      newAuthHash,
            newSalt:          newAuthSalt,
            newEncryptionSalt: newEncSalt,
            reEncryptedEntries
        });

        if (!res.ok) {
            msg.innerText = "Server error — password not changed."; return;
        }

        // 5. Swap the in-memory key so the session keeps working
        derivedKey = newKey;

        document.getElementById('new-master-pass').value    = "";
        document.getElementById('confirm-master-pass').value = "";
        msg.innerText = "✓ Password changed successfully.";

    } catch (e) {
        console.error("Change password failed:", e);
        msg.innerText = "Unexpected error — password may not have changed.";
    }
}

function setActiveTab(activeId) {
    document.querySelectorAll('#vault-tabs button').forEach(btn => btn.classList.remove('active'));
    document.getElementById(activeId)?.classList.add('active');
}

function filterEntries() {
    const query = document.getElementById('search-entries').value.toLowerCase();
    const rows = document.getElementById('password-list').querySelectorAll('tr');
    rows.forEach(row => {
        const searchable = row.dataset.search || row.textContent.toLowerCase();
        row.style.display = searchable.includes(query) ? '' : 'none';
    });
}

// Global activity listeners to reset the session timer
['mousedown', 'mousemove', 'keydown', 'scroll', 'touchstart'].forEach(name => {
    document.addEventListener(name, resetLogoutTimer, true);
});

// Global event wiring
document.addEventListener('DOMContentLoaded', () => {
    // Auth
    document.getElementById('auth-btn')?.addEventListener('click', handleAuth);
    document.getElementById('toggle-link')?.addEventListener('click', (e) => {
        e.preventDefault();
        toggleMode();
    });

    // Enter key on auth fields
    document.getElementById('vault-id')?.addEventListener('keydown', e => smartEnter(e, handleAuth));
    document.getElementById('master-pass')?.addEventListener('keydown', e => smartEnter(e, handleAuth));

    // Vault header
    document.getElementById('logout-btn')?.addEventListener('click', logout);

    // Navigation tabs
    document.getElementById('tab-entries')?.addEventListener('click', showVaultContent);
    document.getElementById('tab-settings')?.addEventListener('click', openSettings);

    // password confirmation
    document.getElementById('confirm-pass-modal')?.addEventListener('click', e => {
    if (e.target === e.currentTarget) {
        document.getElementById('modal-cancel-btn').click();
    }
    });
    
    // Changing password
    document.getElementById('change-password-btn')?.addEventListener('click', changePassword);

    // Password generation & visibility
    document.getElementById('gen-pass-btn')?.addEventListener('click', generateSecurePassword);
    document.getElementById('toggle-visibility')?.addEventListener('click', togglePasswordVisibility);
    document.getElementById('pass-length')?.addEventListener('input', (e) => {
        const valSpan = document.getElementById('length-val');
        if (valSpan) valSpan.innerText = e.target.value;
    });

    // Entry actions — Enter key on service fields
    ['service-name', 'service-username', 'service-url', 'service-pass'].forEach(id => {
        document.getElementById(id)?.addEventListener('keydown', e => smartEnter(e, addEntry));
    });
    document.getElementById('add-entry-btn')?.addEventListener('click', addEntry);
    document.getElementById('edit-entries-btn')?.addEventListener('click', toggleEditMode);
    document.getElementById('delete-all-btn')?.addEventListener('click', deleteAllEntries);
    document.getElementById('search-entries')?.addEventListener('input', filterEntries);

    // Settings & 2FA
    document.getElementById('save-2fa-btn')?.addEventListener('click', save2FASetting);
    document.getElementById('delete-vault-btn')?.addEventListener('click', deleteVault);
    document.getElementById('twofa-confirm-btn')?.addEventListener('click', confirm2FA);
    document.getElementById('twofa-panel-code')?.addEventListener('keydown', e => smartEnter(e, confirm2FA));
    document.getElementById('login-2fa-submit-btn')?.addEventListener('click', submitLogin2FA);
    document.getElementById('login-2fa-code')?.addEventListener('keydown', e => smartEnter(e, submitLogin2FA));
});

// Wipe key materical on tab close or navigation
window.addEventListener('beforeunload', () => {
    wipeSensitiveData();
});

// Expose only safe UI controllers — sensitive variables (derivedKey, etc.) stay private
window.vaultUI = {
    logout,
    showVaultContent,
    openSettings,
    addEntry,
    generateSecurePassword,
    togglePasswordVisibility,
    save2FASetting,
    deleteVault,
    deleteAllEntries,
    toggleEditMode,
    submitLogin2FA,
    smartEnter
};
})();