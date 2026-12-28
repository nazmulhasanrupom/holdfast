// Small helpers. No inline handlers: pages opt in with attributes.

// <input data-prefill-origin>: suggest the address the browser is using.
for (const input of document.querySelectorAll('input[data-prefill-origin]')) {
  if (!input.value) input.value = location.origin;
}

// <button data-copy="text"> or data-copy="#element-id".
async function copyText(text) {
  try {
    if (navigator.clipboard) return await navigator.clipboard.writeText(text);
  } catch {
    // Refused: try the older way.
  }
  // Plain http has no clipboard API.
  const area = document.createElement('textarea');
  area.value = text;
  document.body.append(area);
  area.select();
  const copied = document.execCommand('copy');
  area.remove();
  if (!copied) throw new Error('copy failed');
}

document.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-copy]');
  if (!button) return;
  const value = button.dataset.copy;
  const source = value.startsWith('#') ? document.querySelector(value) : null;
  const label = button.dataset.label ?? (button.dataset.label = button.textContent);
  try {
    await copyText(source ? (source.value ?? source.textContent) : value);
    button.textContent = 'Copied';
  } catch {
    button.textContent = 'Select and copy by hand';
  }
  setTimeout(() => (button.textContent = label), 2000);
});

// data-confirm on a form or its button, then block a second send.
document.addEventListener('submit', (event) => {
  const form = event.target;
  const question = event.submitter?.dataset.confirm ?? form.dataset.confirm;
  if (question && !window.confirm(question)) {
    event.preventDefault();
    return;
  }
  if (form.hasAttribute('data-no-disable')) return;
  // Wait a tick so the pressed button is still part of the sent form.
  setTimeout(() => {
    if (event.defaultPrevented) return;
    for (const button of form.querySelectorAll('button:not([type="button"]):not(:disabled)')) {
      button.disabled = true;
      button.dataset.sent = '';
    }
  });
});

// Buttons stay disabled in the back/forward cache otherwise.
window.addEventListener('pageshow', (event) => {
  if (!event.persisted) return;
  for (const button of document.querySelectorAll('button[data-sent]')) button.disabled = false;
});

// <select data-autosubmit> sends its form when another value is chosen.
for (const select of document.querySelectorAll('select[data-autosubmit]')) {
  select.addEventListener('change', () => select.form.requestSubmit());
}

// <div data-poll="/url" data-state="running">: reload when the state changes.
for (const element of document.querySelectorAll('[data-poll]')) {
  const poll = async () => {
    try {
      const response = await fetch(element.dataset.poll, { headers: { accept: 'application/json' } });
      if (response.ok) {
        const { state, text } = await response.json();
        if (state !== undefined && String(state) !== element.dataset.state) return location.reload();
        const target = text !== undefined && document.querySelector('[data-poll-text]');
        if (target) target.textContent = text;
      }
    } catch {
      // Network hiccup: try again.
    }
    setTimeout(poll, 2000);
  };
  setTimeout(poll, 2000);
}

// Login method: show only the fields of the chosen one. Without JS all fields show.
const authChoices = document.querySelectorAll('input[name="auth_type"]');
const showAuthFields = () => {
  const chosen = document.querySelector('input[name="auth_type"]:checked')?.value;
  for (const group of document.querySelectorAll('[data-auth]')) group.hidden = group.dataset.auth !== chosen;
};
for (const choice of authChoices) choice.addEventListener('change', showAuthFields);
if (authChoices.length) showAuthFields();

// <time datetime="...">: show it in the browser's own time zone.
for (const time of document.querySelectorAll('time[datetime]')) {
  const date = new Date(time.getAttribute('datetime'));
  if (!Number.isNaN(date.getTime())) {
    time.textContent = date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }
}

// <input data-prefill-timezone>: suggest the browser's time zone.
for (const input of document.querySelectorAll('input[data-prefill-timezone]')) {
  if (!input.value) input.value = Intl.DateTimeFormat().resolvedOptions().timeZone ?? '';
}

// <select data-switch> shows only the [data-when] fields of its value.
for (const select of document.querySelectorAll('select[data-switch]')) {
  const show = () => {
    for (const field of select.form.querySelectorAll('[data-when]')) field.hidden = field.dataset.when !== select.value;
  };
  select.addEventListener('change', show);
  show();
}

// <form data-upload>: sends the chosen file in pieces, and goes on after a broken connection.
for (const form of document.querySelectorAll('form[data-upload]')) {
  const input = form.querySelector('input[type="file"]');
  const button = form.querySelector('button');
  const bar = form.querySelector('progress');
  const text = form.querySelector('[data-upload-text]');
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const ask = async (url, options) => {
    const response = await fetch(url, options);
    // A redirect leads to the login page: the answer is not JSON.
    if (response.redirected) throw Object.assign(new Error('Log in again, then upload the file.'), { fatal: true });
    return { status: response.status, data: await response.json() };
  };

  async function send(file) {
    const start = await ask('/import/upload', {
      method: 'POST',
      body: new URLSearchParams({ name: file.name, size: file.size }),
    });
    if (start.status !== 200) throw new Error(start.data.error);
    const url = `/import/upload/${start.data.id}`;
    let offset = 0;
    let failures = 0;
    while (offset < file.size) {
      try {
        const { status, data } = await ask(`${url}?offset=${offset}`, {
          method: 'POST',
          headers: { 'content-type': 'application/octet-stream' },
          body: file.slice(offset, offset + start.data.piece),
        });
        if (status !== 200 && status !== 409) {
          throw Object.assign(new Error(data.error), { fatal: status < 500 || status === 507 });
        }
        // The server says how many bytes it holds.
        if (data.received > offset) failures = 0;
        else if (++failures > 5) throw Object.assign(new Error('The upload stopped moving. Try again.'), { fatal: true });
        else await sleep(1000 * failures);
        offset = data.received;
      } catch (error) {
        if (error.fatal) throw error;
        if (++failures > 5) throw new Error('The upload failed. Check the network and try again.');
        await sleep(1000 * failures);
        const held = await ask(url).catch(() => null);
        if (held?.status === 200) offset = held.data.received;
      }
      bar.value = offset / file.size;
      text.textContent = `${Math.floor((offset / file.size) * 100)}% sent`;
    }
  }

  form.hidden = false;
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const file = input.files[0];
    if (!file) return;
    button.disabled = true;
    bar.hidden = false;
    bar.value = 0;
    text.textContent = 'Uploading…';
    try {
      await send(file);
      location.assign('/import');
    } catch (error) {
      text.textContent = error.message || 'The upload failed. Try again.';
      button.disabled = false;
    }
  });
}
