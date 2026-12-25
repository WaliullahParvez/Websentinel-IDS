/* WebSentinel IDS — login page logic. Copyright (c) 2026 Muhammad Parvez Ahmed. */
(function () {
  'use strict';
  var form = document.getElementById('login-form');
  var errBox = document.getElementById('login-error');
  var btn = document.getElementById('login-btn');

  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    errBox.classList.remove('show');
    btn.disabled = true;
    btn.textContent = 'Signing in…';

    var payload = {
      username: document.getElementById('username').value.trim(),
      password: document.getElementById('password').value,
    };

    fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      credentials: 'same-origin',
    })
      .then(function (res) {
        return res.json().then(function (data) { return { status: res.status, data: data }; });
      })
      .then(function (out) {
        if (out.status >= 200 && out.status < 300) {
          window.location.href = '/';
          return;
        }
        errBox.textContent = (out.data && out.data.error) || 'Sign-in failed. Please try again.';
        errBox.classList.add('show');
        btn.disabled = false;
        btn.textContent = 'Sign in';
      })
      .catch(function () {
        errBox.textContent = 'Unable to reach the server. Please try again.';
        errBox.classList.add('show');
        btn.disabled = false;
        btn.textContent = 'Sign in';
      });
  });
})();
