import * as pdfjsLib from '/public/vendor/pdfjs/pdf.min.mjs';

pdfjsLib.GlobalWorkerOptions.workerSrc = '/public/vendor/pdfjs/pdf.worker.min.mjs';

function blockShortcutsAndMenu(container, noticeEl) {
  if (!container) return;

  const showNotice = (msg) => {
    if (!noticeEl) return;
    noticeEl.textContent = msg;
    noticeEl.classList.remove('tv-hidden');
  };

  container.addEventListener('contextmenu', (e) => {
    e.preventDefault();
    showNotice('Context menu download/save options are disabled for VIEW-only access.');
  });

  document.addEventListener('keydown', (e) => {
    const key = e.key ? e.key.toLowerCase() : '';
    if ((e.ctrlKey || e.metaKey) && (key === 's' || key === 'p')) {
      e.preventDefault();
      showNotice('Download and print shortcuts are disabled for VIEW-only access.');
    }
  });
}

async function initRestrictedPdfViewer(container) {
  const docId = container.getAttribute('data-doc-id');
  const pagesEl = document.getElementById('tv-pdf-pages');
  const statusEl = document.getElementById('tv-pdf-status');
  const noticeEl = document.getElementById('tv-viewer-notice');
  const prevBtn = document.getElementById('tv-pdf-prev');
  const nextBtn = document.getElementById('tv-pdf-next');
  const zoomOutBtn = document.getElementById('tv-pdf-zoom-out');
  const zoomInBtn = document.getElementById('tv-pdf-zoom-in');
  const pageLabel = document.getElementById('tv-pdf-page-label');
  const zoomLabel = document.getElementById('tv-pdf-zoom-label');

  blockShortcutsAndMenu(container, noticeEl);

  let pdfDoc = null;
  let currentPage = 1;
  let scale = 1.2;

  async function renderCurrentPage() {
    if (!pdfDoc) return;
    const page = await pdfDoc.getPage(currentPage);
    const viewport = page.getViewport({ scale });

    pagesEl.innerHTML = '';
    const canvas = document.createElement('canvas');
    canvas.className = 'tv-pdf-canvas';
    const ctx = canvas.getContext('2d');
    const outputScale = window.devicePixelRatio || 1;

    canvas.width = Math.floor(viewport.width * outputScale);
    canvas.height = Math.floor(viewport.height * outputScale);
    canvas.style.width = `${Math.floor(viewport.width)}px`;
    canvas.style.height = `${Math.floor(viewport.height)}px`;

    const transform = outputScale !== 1 ? [outputScale, 0, 0, outputScale, 0, 0] : null;
    await page.render({ canvasContext: ctx, transform, viewport }).promise;
    pagesEl.appendChild(canvas);

    pageLabel.textContent = `Page ${currentPage} of ${pdfDoc.numPages}`;
    zoomLabel.textContent = `${Math.round(scale * 100)}%`;
    prevBtn.disabled = currentPage <= 1;
    nextBtn.disabled = currentPage >= pdfDoc.numPages;
  }

  prevBtn.addEventListener('click', () => {
    if (currentPage > 1) {
      currentPage -= 1;
      renderCurrentPage();
    }
  });

  nextBtn.addEventListener('click', () => {
    if (pdfDoc && currentPage < pdfDoc.numPages) {
      currentPage += 1;
      renderCurrentPage();
    }
  });

  zoomOutBtn.addEventListener('click', () => {
    if (scale > 0.6) {
      scale = Math.max(0.6, Number((scale - 0.2).toFixed(2)));
      renderCurrentPage();
    }
  });

  zoomInBtn.addEventListener('click', () => {
    if (scale < 2.4) {
      scale = Math.min(2.4, Number((scale + 0.2).toFixed(2)));
      renderCurrentPage();
    }
  });

  try {
    const res = await fetch(`/api/documents/${encodeURIComponent(docId)}/view`, {
      credentials: 'same-origin',
    });
    if (!res.ok) {
      throw new Error(`Unable to load document (${res.status}).`);
    }
    const buffer = await res.arrayBuffer();
    const loadingTask = pdfjsLib.getDocument({
      data: new Uint8Array(buffer),
      standardFontDataUrl: '/public/vendor/pdfjs-fonts/',
    });
    pdfDoc = await loadingTask.promise;
    statusEl.classList.add('tv-hidden');
    await renderCurrentPage();
  } catch (err) {
    statusEl.textContent = err.message || 'Failed to render PDF document.';
    statusEl.className = 'tv-alert tv-alert-error';
  }
}

async function initRestrictedTextViewer(container) {
  const docId = container.getAttribute('data-doc-id');
  const preEl = document.getElementById('tv-text-content');
  const noticeEl = document.getElementById('tv-viewer-notice');
  blockShortcutsAndMenu(container, noticeEl);

  try {
    const res = await fetch(`/api/documents/${encodeURIComponent(docId)}/view`, {
      credentials: 'same-origin',
    });
    if (!res.ok) {
      throw new Error(`Unable to load text document (${res.status}).`);
    }
    preEl.textContent = await res.text();
  } catch (err) {
    preEl.textContent = err.message || 'Failed to load document.';
  }
}

function initRestrictedImageViewer(container) {
  const noticeEl = document.getElementById('tv-viewer-notice');
  blockShortcutsAndMenu(container, noticeEl);
}

const pdfContainer = document.getElementById('tv-restricted-pdf-viewer');
if (pdfContainer) {
  initRestrictedPdfViewer(pdfContainer);
}

const textContainer = document.getElementById('tv-restricted-text-viewer');
if (textContainer) {
  initRestrictedTextViewer(textContainer);
}

const imageContainer = document.getElementById('tv-restricted-image-viewer');
if (imageContainer) {
  initRestrictedImageViewer(imageContainer);
}
