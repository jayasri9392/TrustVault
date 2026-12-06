(function () {
  const host = document.getElementById('tv-semantic-bloom-host');
  const iframe = document.getElementById('tv-semantic-bloom-frame');
  if (!host || !iframe) return;

  const motionQuery = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  let hostVisible = true;
  let documentVisible = typeof document === 'undefined' || !document.hidden;
  let prefersReduced = motionQuery ? motionQuery.matches : false;

  function computeSize() {
    return window.innerWidth < 640 ? 0.85 : 1;
  }

  function postControls() {
    if (!iframe.contentWindow) return;
    const paused = !hostVisible || !documentVisible || prefersReduced;
    iframe.contentWindow.postMessage(
      {
        type: 'semantic-bloom-controls',
        controls: {
          text: 'TrustVault',
          size: computeSize(),
          paused,
        },
      },
      '*'
    );
  }

  let observer = null;
  if (typeof IntersectionObserver !== 'undefined') {
    observer = new IntersectionObserver(([entry]) => {
      hostVisible = entry ? entry.isIntersecting : true;
      postControls();
    });
    observer.observe(iframe);
  }

  const onVisibilityChange = () => {
    documentVisible = !document.hidden;
    postControls();
  };

  const onMotionChange = (e) => {
    prefersReduced = Boolean(e.matches);
    postControls();
  };

  const onResize = () => {
    postControls();
  };

  document.addEventListener('visibilitychange', onVisibilityChange);
  window.addEventListener('resize', onResize);
  iframe.addEventListener('load', postControls);

  if (motionQuery) {
    if (motionQuery.addEventListener) {
      motionQuery.addEventListener('change', onMotionChange);
    } else if (motionQuery.addListener) {
      motionQuery.addListener(onMotionChange);
    }
  }

  window.addEventListener('pagehide', () => {
    if (observer) observer.disconnect();
    document.removeEventListener('visibilitychange', onVisibilityChange);
    window.removeEventListener('resize', onResize);
    if (motionQuery) {
      if (motionQuery.removeEventListener) {
        motionQuery.removeEventListener('change', onMotionChange);
      } else if (motionQuery.removeListener) {
        motionQuery.removeListener(onMotionChange);
      }
    }
  });
})();
