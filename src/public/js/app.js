(function () {
  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') : '';
  }

  function setCsrfToken(token) {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && token) {
      meta.setAttribute('content', token);
    }
  }

  function showAlert(container, message, type) {
    if (!container) return;
    container.textContent = message;
    container.className = `tv-alert ${type === 'success' ? 'tv-alert-success' : 'tv-alert-error'}`;
    container.classList.remove('tv-hidden');
  }

  function clearAlert(container) {
    if (!container) return;
    container.textContent = '';
    container.classList.add('tv-hidden');
  }

  async function apiRequest(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (options.method && options.method !== 'GET') {
      headers['X-CSRF-Token'] = getCsrfToken();
    }
    if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }

    const res = await fetch(url, {
      ...options,
      headers,
      credentials: 'same-origin',
    });

    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await res.json() : {};

    if (!res.ok) {
      const msg = data.error || `Request failed (${res.status})`;
      const err = new Error(msg);
      err.status = res.status;
      err.code = data.code;
      throw err;
    }

    return data;
  }

  // Logout handler
  const logoutBtn = document.getElementById('tv-logout-btn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
      logoutBtn.disabled = true;
      try {
        await apiRequest('/api/auth/logout', { method: 'POST' });
        window.location.href = '/login';
      } catch (err) {
        logoutBtn.disabled = false;
        alert(err.message);
      }
    });
  }

  // Registration form
  const registerForm = document.getElementById('tv-register-form');
  if (registerForm) {
    const alertBox = document.getElementById('tv-auth-alert');
    registerForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearAlert(alertBox);
      const submitBtn = registerForm.querySelector('button[type="submit"]');
      submitBtn.disabled = true;

      try {
        const formData = new FormData(registerForm);
        await apiRequest('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({
            name: formData.get('name'),
            email: formData.get('email'),
            password: formData.get('password'),
            confirmPassword: formData.get('confirmPassword'),
          }),
        });
        showAlert(alertBox, 'Account created! Redirecting to login...', 'success');
        setTimeout(() => {
          window.location.href = '/login';
        }, 700);
      } catch (err) {
        showAlert(alertBox, err.message, 'error');
        submitBtn.disabled = false;
      }
    });
  }

  // Login form
  const loginForm = document.getElementById('tv-login-form');
  if (loginForm) {
    const alertBox = document.getElementById('tv-auth-alert');
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearAlert(alertBox);
      const submitBtn = loginForm.querySelector('button[type="submit"]');
      submitBtn.disabled = true;

      try {
        const formData = new FormData(loginForm);
        const data = await apiRequest('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            email: formData.get('email'),
            password: formData.get('password'),
          }),
        });
        if (data.csrfToken) {
          setCsrfToken(data.csrfToken);
        }
        window.location.href = '/dashboard';
      } catch (err) {
        showAlert(alertBox, err.message, 'error');
        submitBtn.disabled = false;
      }
    });
  }

  // Upload modal & dedicated upload form
  function bindUploadForm(formId, alertId, onSuccess) {
    const form = document.getElementById(formId);
    if (!form) return;
    const alertBox = document.getElementById(alertId);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearAlert(alertBox);
      const submitBtn = form.querySelector('button[type="submit"]');
      const fileInput = form.querySelector('input[type="file"]');
      if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
        showAlert(alertBox, 'Please choose a file to upload.', 'error');
        return;
      }

      submitBtn.disabled = true;
      submitBtn.textContent = 'Uploading...';

      try {
        const body = new FormData();
        body.append('file', fileInput.files[0]);
        const res = await apiRequest('/api/documents', {
          method: 'POST',
          body,
        });
        showAlert(alertBox, `Uploaded "${res.document.filename}" securely.`, 'success');
        if (onSuccess) {
          onSuccess(res.document);
        }
      } catch (err) {
        showAlert(alertBox, err.message, 'error');
        submitBtn.disabled = false;
        submitBtn.textContent = 'Upload Confidential File';
      }
    });
  }

  bindUploadForm('tv-upload-page-form', 'tv-upload-alert', (doc) => {
    setTimeout(() => {
      window.location.href = `/documents/${doc.id}`;
    }, 600);
  });

  bindUploadForm('tv-upload-modal-form', 'tv-upload-modal-alert', () => {
    setTimeout(() => {
      window.location.reload();
    }, 500);
  });

  // Modal open/close helpers
  const uploadModal = document.getElementById('tv-upload-modal');
  document.querySelectorAll('[data-open-upload-modal]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (uploadModal) uploadModal.classList.remove('tv-hidden');
    });
  });
  document.querySelectorAll('[data-close-upload-modal]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (uploadModal) uploadModal.classList.add('tv-hidden');
    });
  });

  // Share modal
  const shareModal = document.getElementById('tv-share-modal');
  const shareDocIdInput = document.getElementById('tv-share-doc-id');
  const shareDocTitle = document.getElementById('tv-share-doc-name');
  const shareEmailInput = document.getElementById('tv-share-email');
  const shareSearchResults = document.getElementById('tv-share-search-results');
  const shareForm = document.getElementById('tv-share-form');
  const shareAlert = document.getElementById('tv-share-alert');

  document.querySelectorAll('[data-open-share-modal]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!shareModal) return;
      shareDocIdInput.value = btn.getAttribute('data-doc-id') || '';
      shareDocTitle.textContent = btn.getAttribute('data-doc-name') || 'Document';
      clearAlert(shareAlert);
      if (shareSearchResults) shareSearchResults.classList.add('tv-hidden');
      shareModal.classList.remove('tv-hidden');
    });
  });

  document.querySelectorAll('[data-close-share-modal]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (shareModal) shareModal.classList.add('tv-hidden');
    });
  });

  if (shareEmailInput && shareSearchResults) {
    let searchTimer = null;
    const exactEmailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    shareEmailInput.addEventListener('input', () => {
      clearTimeout(searchTimer);
      const q = shareEmailInput.value.trim().toLowerCase();
      if (!exactEmailRegex.test(q)) {
        shareSearchResults.classList.add('tv-hidden');
        shareSearchResults.innerHTML = '';
        return;
      }

      searchTimer = setTimeout(async () => {
        try {
          const data = await apiRequest(`/api/users/search?email=${encodeURIComponent(q)}`);
          if (!data.users || data.users.length === 0) {
            shareSearchResults.classList.add('tv-hidden');
            shareSearchResults.innerHTML = '';
            return;
          }
          shareSearchResults.innerHTML = '';
          data.users.forEach((u) => {
            const item = document.createElement('button');
            item.type = 'button';
            item.className = 'tv-search-item';
            item.textContent = `${u.name} (${u.email})`;
            item.addEventListener('click', () => {
              shareEmailInput.value = u.email;
              shareSearchResults.classList.add('tv-hidden');
            });
            shareSearchResults.appendChild(item);
          });
          shareSearchResults.classList.remove('tv-hidden');
        } catch {
          shareSearchResults.classList.add('tv-hidden');
        }
      }, 220);
    });
  }

  if (shareForm) {
    shareForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearAlert(shareAlert);
      const docId = shareDocIdInput.value;
      const email = shareEmailInput.value.trim();
      const permission = document.getElementById('tv-share-permission').value;
      const submitBtn = shareForm.querySelector('button[type="submit"]');
      submitBtn.disabled = true;

      try {
        await apiRequest(`/api/documents/${encodeURIComponent(docId)}/shares`, {
          method: 'POST',
          body: JSON.stringify({ email, permission }),
        });
        showAlert(shareAlert, `Granted ${permission.toUpperCase()} access to ${email}.`, 'success');
        setTimeout(() => {
          window.location.reload();
        }, 550);
      } catch (err) {
        showAlert(shareAlert, err.message, 'error');
        submitBtn.disabled = false;
      }
    });
  }

  // Document deletion buttons
  const pageAlert = document.getElementById('tv-page-alert');
  document.querySelectorAll('[data-delete-doc]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const docId = btn.getAttribute('data-doc-id');
      const docName = btn.getAttribute('data-doc-name') || 'this document';
      if (!window.confirm(`Permanently delete "${docName}"? Audit history will be preserved.`)) {
        return;
      }
      btn.disabled = true;
      try {
        await apiRequest(`/api/documents/${encodeURIComponent(docId)}`, { method: 'DELETE' });
        if (btn.getAttribute('data-redirect')) {
          window.location.href = btn.getAttribute('data-redirect');
        } else {
          window.location.reload();
        }
      } catch (err) {
        showAlert(pageAlert, err.message, 'error');
        btn.disabled = false;
      }
    });
  });

  // Manage Permissions page: update permission & revoke share
  document.querySelectorAll('[data-update-share]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const docId = btn.getAttribute('data-doc-id');
      const userId = btn.getAttribute('data-user-id');
      const select = document.getElementById(`perm-select-${userId}`);
      if (!select) return;

      btn.disabled = true;
      try {
        await apiRequest(
          `/api/documents/${encodeURIComponent(docId)}/shares/${encodeURIComponent(userId)}`,
          {
            method: 'PATCH',
            body: JSON.stringify({ permission: select.value }),
          }
        );
        window.location.reload();
      } catch (err) {
        showAlert(pageAlert, err.message, 'error');
        btn.disabled = false;
      }
    });
  });

  document.querySelectorAll('[data-revoke-share]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const docId = btn.getAttribute('data-doc-id');
      const userId = btn.getAttribute('data-user-id');
      const email = btn.getAttribute('data-user-email') || 'this user';
      if (!window.confirm(`Immediately revoke ${email}'s access to this document?`)) {
        return;
      }
      btn.disabled = true;
      try {
        await apiRequest(
          `/api/documents/${encodeURIComponent(docId)}/shares/${encodeURIComponent(userId)}`,
          { method: 'DELETE' }
        );
        window.location.reload();
      } catch (err) {
        showAlert(pageAlert, err.message, 'error');
        btn.disabled = false;
      }
    });
  });

  // Audit verify button on Audit History page
  const verifyChainBtn = document.getElementById('tv-verify-chain-btn');
  const verifyStatusBox = document.getElementById('tv-verify-status-box');
  if (verifyChainBtn && verifyStatusBox) {
    verifyChainBtn.addEventListener('click', async () => {
      verifyChainBtn.disabled = true;
      verifyChainBtn.textContent = 'Verifying...';
      try {
        const res = await apiRequest('/api/audit/verify');
        if (res.valid) {
          showAlert(
            verifyStatusBox,
            `Hash chain verified intact across ${res.totalEntries} audit entries (latest hash: ${res.latestHash.slice(0, 16)}...).`,
            'success'
          );
        } else {
          showAlert(
            verifyStatusBox,
            `WARNING: Audit chain integrity failure detected (${res.invalidCount} invalid entries)!`,
            'error'
          );
        }
      } catch (err) {
        showAlert(verifyStatusBox, err.message, 'error');
      } finally {
        verifyChainBtn.disabled = false;
        verifyChainBtn.textContent = 'Verify Hash Chain';
      }
    });
  }
})();
