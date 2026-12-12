(function () {
  'use strict';

  // Captcha refresh
  var img = document.getElementById('captcha-img');
  var btn = document.getElementById('captcha-refresh');
  if (img && btn) {
    btn.addEventListener('click', function () {
      img.src = 'captcha.php?' + Date.now();
    });
  }

  // Confirmation for destructive forms
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (ev) {
      if (!window.confirm(f.getAttribute('data-confirm'))) ev.preventDefault();
    });
  });

  // Live password checklist (server-side validation is authoritative)
  var form = document.getElementById('pw-form');
  if (!form) return;
  var pw = document.getElementById('new_password');
  var cf = document.getElementById('confirm_password');
  var list = document.getElementById('pw-checks');
  var min = parseInt(form.dataset.min, 10);
  var specials = form.dataset.specials;
  var names = (form.dataset.names || '').split(/[\s._-]+/).filter(function (n) { return n.length >= 3; });

  function esc(s) { return s.replace(/[\\\]\-^]/g, '\\$&'); }
  var specialRe = new RegExp('[' + esc(specials) + ']');
  var allowedRe = new RegExp('^[A-Za-z0-9' + esc(specials) + ']*$');

  function hasSequence(s) {
    s = s.toLowerCase();
    for (var i = 0; i + 3 <= s.length; i++) {
      var c = s.substr(i, 3);
      if (!/^[a-z]{3}$|^[0-9]{3}$/.test(c)) continue;
      var d1 = c.charCodeAt(1) - c.charCodeAt(0), d2 = c.charCodeAt(2) - c.charCodeAt(1);
      if ((d1 === 1 && d2 === 1) || (d1 === -1 && d2 === -1)) return true;
    }
    return false;
  }

  function render() {
    var v = pw.value, lower = v.toLowerCase();
    var classes = [/[A-Z]/.test(v), /[a-z]/.test(v), /[0-9]/.test(v), specialRe.test(v)].filter(Boolean).length;
    var checks = [
      [v.length >= min, 'At least ' + min + ' characters'],
      [classes >= 3, '3 of 4: upper, lower, number, special (' + specials.split('').join(' ') + ')'],
      [v === '' || allowedRe.test(v), 'Only letters, numbers and the allowed special characters'],
      [v !== '' && !names.some(function (n) { return lower.indexOf(n) !== -1; }), 'No first/last name or user ID'],
      [v !== '' && lower.indexOf('bhel') === -1, 'No domain name (bhel)'],
      [v !== '' && !hasSequence(v), 'No 3 consecutive letters/numbers (abc, 123)'],
      [v !== '' && v === cf.value, 'Confirmation matches']
    ];
    list.innerHTML = '';
    checks.forEach(function (c) {
      var li = document.createElement('li');
      li.className = c[0] ? 'ok' : 'bad';
      li.textContent = c[1];
      list.appendChild(li);
    });
  }
  pw.addEventListener('input', render);
  cf.addEventListener('input', render);
  render();
})();
