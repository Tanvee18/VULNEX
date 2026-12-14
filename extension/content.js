// content.js
function collectScriptMetadata() {
  const scripts = document.scripts;
  const scriptsData = [];
  scripts.forEach(script => {
    scriptsData.push({
      src: script.src || '',
      type: script.type || 'text/javascript',
      async: script.async,
      defer: script.defer,
      integrity: script.integrity || '',
      crossorigin: script.crossOrigin || '',
      id: script.id || ''
    });
  });
  return scriptsData;
}

// Main collection
function collect() {
  const data = {
    origin: location.origin,
    url: location.href,
    script_metadata: collectScriptMetadata(),
  };
  chrome.runtime.sendMessage({type: 'collect-observation', data});
}

// Listen for DOM ready
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', collect);
} else {
  collect();
}
