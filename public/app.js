document.addEventListener('DOMContentLoaded', () => {
    const loginForm = document.getElementById('login-form');
    const signupForm = document.getElementById('signup-form');
    const authCard = document.getElementById('auth-card');
    const dashboard = document.getElementById('dashboard');
    const showSignup = document.getElementById('show-signup');
    const showLogin = document.getElementById('show-login');
    const messageEl = document.getElementById('message');
    const cardSubtitle = document.getElementById('card-subtitle');
    const userDisplayName = document.getElementById('user-display-name');
    const logoutBtn = document.getElementById('logout-btn');
    const twoFactorForm = document.getElementById('2fa-form');
    const twoFactorToggle = document.getElementById('2fa-toggle');
    const deleteModal = document.getElementById('delete-modal');
    const showDeleteModalBtn = document.getElementById('show-delete-modal');
    const cancelDeleteBtn = document.getElementById('cancel-delete');
    const confirmDeleteBtn = document.getElementById('confirm-delete');

    // --- UI Toggles ---

    showSignup.addEventListener('click', (e) => {
        e.preventDefault();
        loginForm.classList.add('hidden');
        signupForm.classList.remove('hidden');
        cardSubtitle.textContent = 'Create your secure account today.';
        clearMessage();
    });

    showLogin.addEventListener('click', (e) => {
        e.preventDefault();
        signupForm.classList.add('hidden');
        loginForm.classList.remove('hidden');
        cardSubtitle.textContent = 'Welcome back! Please login to continue.';
        clearMessage();
    });

    // --- API Interactions ---

    const showMessage = (text, type = 'error') => {
        messageEl.textContent = text; // Use textContent to prevent XSS
        messageEl.className = `message ${type}`;
    };

    const clearMessage = () => {
        messageEl.textContent = '';
        messageEl.className = 'message';
    };

    // --- CSRF Management ---
    let csrfToken = null;

    async function refreshCsrfToken() {
        try {
            const res = await fetch('/api/csrf-token');
            const data = await res.json();
            csrfToken = data.token;
        } catch (err) {
            console.error('Failed to fetch CSRF token');
        }
    }

    // Signup
    signupForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const username = document.getElementById('signup-username').value;
        const email = document.getElementById('signup-email').value;
        const password = document.getElementById('signup-password').value;

        if (password.length < 10 || !/\d/.test(password) || !/[A-Z]/.test(password)) {
            showMessage('Password: 10+ chars, 1 number, 1 uppercase letter');
            return;
        }

        try {
            const res = await fetch('/api/signup', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'x-csrf-token': csrfToken
                },
                body: JSON.stringify({ username, email, password })
            });

            const data = await res.json();

            if (res.ok) {
                showMessage('Account created! You can now log in.', 'success');
                signupForm.reset();
                setTimeout(() => showLogin.click(), 2000);
            } else {
                showMessage(data.message || 'Signup failed');
            }
        } catch (err) {
            showMessage('Connection error. Is the server running?');
        }
    });

    // Login
    loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const email = document.getElementById('login-email').value;
        const password = document.getElementById('login-password').value;

        try {
            const res = await fetch('/api/login', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'x-csrf-token': csrfToken
                },
                body: JSON.stringify({ email, password })
            });

            const data = await res.json();

            if (res.ok) {
                if (data.require_2fa) {
                    loginForm.classList.add('hidden');
                    twoFactorForm.classList.remove('hidden');
                    cardSubtitle.textContent = 'Enter your security code.';
                } else {
                    checkAuth();
                }
            } else {
                showMessage(data.message || 'Login failed');
            }
        } catch (err) {
            showMessage('Connection error. Is the server running?');
        }
    });

    // 2FA Verification
    twoFactorForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const code = document.getElementById('2fa-code').value;

        try {
            const res = await fetch('/api/verify-2fa', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'x-csrf-token': csrfToken
                },
                body: JSON.stringify({ code })
            });

            const data = await res.json();

            if (res.ok) {
                twoFactorForm.classList.add('hidden');
                checkAuth();
            } else {
                showMessage(data.message || 'Verification failed');
            }
        } catch (err) {
            showMessage('Connection error.');
        }
    });

    // 2FA Toggle
    twoFactorToggle.addEventListener('change', async () => {
        const enabled = twoFactorToggle.checked;
        try {
            const res = await fetch('/api/toggle-2fa', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'x-csrf-token': csrfToken
                },
                body: JSON.stringify({ enabled })
            });
            const data = await res.json();
            if (!res.ok) {
                twoFactorToggle.checked = !enabled; // Revert on failure
                showMessage(data.message || 'Failed to update 2FA');
            }
        } catch (err) {
            twoFactorToggle.checked = !enabled;
            showMessage('Connection error.');
        }
    });

    // Account Deletion
    showDeleteModalBtn.addEventListener('click', () => {
        deleteModal.classList.remove('hidden');
    });

    cancelDeleteBtn.addEventListener('click', () => {
        deleteModal.classList.add('hidden');
    });

    confirmDeleteBtn.addEventListener('click', async () => {
        const password = document.getElementById('delete-confirm-password').value;
        if (!password) {
            alert('Please enter your password to confirm.');
            return;
        }

        try {
            const res = await fetch('/api/delete-account', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'x-csrf-token': csrfToken
                },
                body: JSON.stringify({ password })
            });

            const data = await res.json();
            if (res.ok) {
                deleteModal.classList.add('hidden');
                refreshCsrfToken().then(() => checkAuth());
                alert('Your account has been permanently deleted.');
            } else {
                alert(data.message || 'Deletion failed');
            }
        } catch (err) {
            alert('Connection error.');
        }
    });

    // Logout
    logoutBtn.addEventListener('click', async () => {
        try {
            await fetch('/api/logout', {
                method: 'POST',
                headers: { 'x-csrf-token': csrfToken }
            });
            refreshCsrfToken(); // Refresh after logout
            checkAuth();
        } catch (err) {
            console.error('Logout failed', err);
        }
    });

    // Check Auth Status
    async function checkAuth() {
        try {
            const res = await fetch('/api/auth-status');
            const data = await res.json();

            if (data.authenticated) {
                authCard.classList.add('hidden');
                twoFactorForm.classList.add('hidden');
                dashboard.classList.remove('hidden');
                userDisplayName.textContent = data.username;
                twoFactorToggle.checked = !!data.twoFactorEnabled;
                fetchAuditLogs();
            } else {
                authCard.classList.remove('hidden');
                dashboard.classList.add('hidden');
            }
        } catch (err) {
            console.error('Auth check failed', err);
        }
    }

    // Fetch Security Audit Logs
    async function fetchAuditLogs() {
        const logsList = document.getElementById('audit-logs-list');
        try {
            const res = await fetch('/api/audit-logs');
            const logs = await res.json();

            if (res.ok) {
                if (logs.length === 0) {
                    logsList.innerHTML = '<p class="text-muted">No recent events.</p>';
                    return;
                }

                logsList.innerHTML = logs.map(log => `
                    <div class="log-item">
                        <span class="log-status ${log.status}">${log.status.toUpperCase()}</span>
                        <span class="log-ip">${log.ip_address}</span>
                        <span class="log-time">${new Date(log.timestamp).toLocaleString()}</span>
                    </div>
                `).join('');
            }
        } catch (err) {
            console.error('Failed to fetch logs', err);
        }
    }

    // Initial check
    refreshCsrfToken().then(() => checkAuth());
});
