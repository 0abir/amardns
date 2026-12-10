(function() {
  var host = window.location.hostname || 'localhost';
  var origin = window.location.origin || ('https://' + host);
  var dohEl = document.getElementById('doh-url');
  var dotEl = document.getElementById('dot-host');
  if (dohEl) {
    var dohFull = origin + '/dns-query';
    dohEl.textContent = dohFull;
    dohEl.title = dohFull;
  }
  if (dotEl) {
    dotEl.textContent = host;
    dotEl.title = host;
  }

  function copy(text, btn) {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(text).then(function() {
        btn.textContent = 'Copied';
        btn.style.color = 'var(--acc1)';
        btn.style.borderColor = 'var(--acc1)';
        setTimeout(function(){
          btn.textContent = 'Copy';
          btn.style.color = '';
          btn.style.borderColor = '';
        }, 1500);
      });
    }
  }

  var cDoh = document.getElementById('copy-doh');
  var cDot = document.getElementById('copy-dot');
  if (cDoh) cDoh.addEventListener('click', function() { copy(origin + '/dns-query', this); });
  if (cDot) cDot.addEventListener('click', function() { copy(host, this); });

  var form = document.getElementById('unlock-form');
  var input = document.getElementById('key-input');
  var errMsg = document.getElementById('error-msg');

  if (form && input) {
    form.addEventListener('submit', function(e) {
      e.preventDefault();
      var val = (input.value || '').trim();
      if (!val) {
        if (errMsg) errMsg.style.display = 'block';
        return;
      }
      if (val.startsWith('http://') || val.startsWith('https://')) {
        try {
          var u = new URL(val);
          val = u.pathname.replace(/^\/+/, '');
        } catch(_) {}
      }
      val = val.replace(/^\/+/, '');
      fetch('/api/session', {
        method: 'POST',
        headers: {authorization: 'Bearer ' + val},
        cache: 'no-store'
      }).then(function(response) {
        if (!response.ok) throw new Error('Authentication failed');
        input.value = '';
        window.location.replace('/dashboard');
      }).catch(function() {
        if (errMsg) errMsg.style.display = 'block';
      });
    });
  }
})();
