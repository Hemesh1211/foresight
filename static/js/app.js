// Foresight — Client-side interactive helpers

function openModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.add('open');
}

function closeModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.remove('open');
}

document.addEventListener('click', (e) => {
  if (e.target.classList.contains('modal-backdrop')) {
    e.target.classList.remove('open');
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    document.querySelectorAll('.modal-backdrop.open').forEach((m) => m.classList.remove('open'));
  }
});

function renderPlotlyChart(elementId, rawJson) {
  const el = document.getElementById(elementId);
  if (!el || !rawJson || typeof Plotly === 'undefined') return;
  try {
    const spec = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
    if (!spec || !spec.data) return;
    Plotly.newPlot(el, spec.data, spec.layout || {}, {
      responsive: true,
      displaylogo: false,
      modeBarButtonsToRemove: ['lasso2d', 'select2d'],
    });
  } catch (err) {
    console.error('Plotly render failed for', elementId, err);
  }
}

function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') : '';
}

async function toggleNoteReport(noteId, btn) {
  try {
    const res = await fetch(`/api/notes/${noteId}/toggle-report`, {
      method: 'POST',
      headers: { 'X-CSRF-Token': getCsrfToken() },
    });
    if (!res.ok) return;
    const data = await res.json();
    if (data.include_in_report) {
      btn.className = 'btn btn-sm btn-emerald';
      btn.textContent = 'In Report';
    } else {
      btn.className = 'btn btn-sm';
      btn.textContent = 'Excluded';
    }
  } catch (err) {
    console.error(err);
  }
}

function copyText(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(() => { btn.textContent = orig; }, 1200);
  });
}

function filterTableRows(inputId, tableId) {
  const input = document.getElementById(inputId);
  const table = document.getElementById(tableId);
  if (!input || !table) return;
  const q = input.value.toLowerCase();
  table.querySelectorAll('tbody tr').forEach((tr) => {
    tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
  });
}

function humanBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

document.addEventListener('DOMContentLoaded', () => {
  const zone = document.getElementById('uploadDropzone');
  const input = document.getElementById('evidenceFilesInput');
  const queue = document.getElementById('selectedFilesQueue');
  if (!zone || !input || !queue) return;

  function renderQueue(files) {
    queue.innerHTML = '';
    if (!files || !files.length) return;
    let total = 0;
    Array.from(files).forEach((f) => {
      total += f.size;
      const row = document.createElement('div');
      row.className = 'file-queue-item';
      const name = document.createElement('span');
      name.textContent = f.name;
      const size = document.createElement('span');
      size.textContent = humanBytes(f.size);
      row.appendChild(name);
      row.appendChild(size);
      queue.appendChild(row);
    });
    const summary = document.createElement('div');
    summary.className = 'subtle';
    summary.style.marginTop = '4px';
    summary.textContent = `${files.length} file(s) selected · ${humanBytes(total)} total`;
    queue.appendChild(summary);
  }

  zone.addEventListener('click', () => input.click());
  input.addEventListener('change', () => renderQueue(input.files));

  ['dragenter', 'dragover'].forEach((evt) => {
    zone.addEventListener(evt, (e) => {
      e.preventDefault();
      zone.classList.add('dragover');
    });
  });
  ['dragleave', 'drop'].forEach((evt) => {
    zone.addEventListener(evt, (e) => {
      e.preventDefault();
      zone.classList.remove('dragover');
    });
  });
  zone.addEventListener('drop', (e) => {
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
      input.files = e.dataTransfer.files;
      renderQueue(input.files);
    }
  });
});
