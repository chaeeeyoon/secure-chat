(function () {
  const cfg = JSON.parse(document.getElementById('chat-config').textContent);
  const messagesEl = document.getElementById('messages');
  const chatForm = document.getElementById('chat-form');
  const msgInput = document.getElementById('msg-input');
  const fileInput = document.getElementById('file-input');
  const urlForm = document.getElementById('url-form');
  const urlInput = document.getElementById('url-input');

  // Escape everything we render client-side too — defence in depth even though
  // the server also treats all stored content as untrusted plain text.
  function escapeHtml(s) {
    const d = document.createElement('div');
    d.innerText = s;
    return d.innerHTML;
  }

  function appendMessage(m) {
    const mine = m.from ? (m.from === cfg.myUsername) : m.mine;
    const div = document.createElement('div');
    div.className = 'msg ' + (mine ? 'mine' : 'theirs');

    if (m.type === 'text') {
      div.innerHTML = escapeHtml(m.content);
    } else if (m.type === 'image') {
      const img = document.createElement('img');
      img.src = m.file_url;
      img.alt = escapeHtml(m.file_name || 'image');
      img.className = 'chat-image';
      div.appendChild(img);
    } else if (m.type === 'file') {
      const a = document.createElement('a');
      a.href = m.file_url;
      a.textContent = '📎 ' + (m.file_name || 'file');
      a.rel = 'noopener noreferrer';
      div.appendChild(a);
    } else if (m.type === 'url') {
      let preview = {};
      try { preview = JSON.parse(m.content); } catch (e) { preview = { url: m.content }; }
      const box = document.createElement('a');
      box.href = preview.url;
      box.target = '_blank';
      box.rel = 'noopener noreferrer';
      box.className = 'url-preview';
      box.innerHTML = '<b>' + escapeHtml(preview.title || preview.url) + '</b><br>' +
                       '<span>' + escapeHtml(preview.description || '') + '</span><br>' +
                       '<small>' + escapeHtml(preview.url) + '</small>';
      div.appendChild(box);
    }
    messagesEl.appendChild(div);
    messagesEl.scrollTop = messagesEl.scrollHeight;
  }

  async function loadHistory() {
    const res = await fetch('/api/messages.php?with=' + encodeURIComponent(cfg.peerUsername));
    if (!res.ok) return;
    const rows = await res.json();
    rows.forEach(appendMessage);
  }

  let socket;
  function connect() {
    socket = new WebSocket(cfg.wsUrl);
    socket.onopen = () => {
      socket.send(JSON.stringify({ type: 'auth', token: cfg.wsToken, peer: cfg.peerUsername }));
    };
    socket.onmessage = (evt) => {
      let data;
      try { data = JSON.parse(evt.data); } catch (e) { return; }
      if (data.type === 'error') {
        console.error('chat error:', data.message);
        return;
      }
      if (data.type === 'auth_ok') return;
      appendMessage(data);
    };
    socket.onclose = () => {
      // simple reconnect backoff
      setTimeout(connect, 2000);
    };
  }
  connect();

  chatForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const text = msgInput.value.trim();
    const file = fileInput.files[0];

    if (file) {
      const kind = file.type.startsWith('image/') ? 'image' : 'file';
      const fd = new FormData();
      fd.append('file', file);
      fd.append('with', cfg.peerUsername);
      fd.append('kind', kind);
      fd.append('csrf_token', cfg.csrfToken);
      const res = await fetch('/api/upload.php', { method: 'POST', body: fd });
      const data = await res.json();
      if (!data.ok) { alert('업로드 실패: ' + data.error); return; }
      socket.send(JSON.stringify({
        type: data.type, stored: data.stored, original: data.original, mime: data.mime,
      }));
      fileInput.value = '';
    }

    if (text) {
      socket.send(JSON.stringify({ type: 'text', content: text }));
      msgInput.value = '';
    }
  });

  urlForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const url = urlInput.value.trim();
    if (!url) return;
    const res = await fetch('/api/url_preview.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': cfg.csrfToken },
      body: JSON.stringify({ url }),
    });
    const preview = await res.json();
    if (!preview.ok) { alert('미리보기 실패: ' + preview.error); return; }
    socket.send(JSON.stringify({ type: 'url', url: preview.url, title: preview.title, description: preview.description }));
    urlInput.value = '';
  });

  loadHistory();
})();
