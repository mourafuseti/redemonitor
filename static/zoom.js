(function () {
  const stage = document.getElementById("map-zoom-stage");
  const canvas = document.getElementById("network-map-canvas");
  const zoomOut = document.getElementById("map-zoom-out");
  const zoomIn = document.getElementById("map-zoom-in");
  const zoomValue = document.getElementById("map-zoom-value");
  if (!stage || !canvas || !zoomOut || !zoomIn || !zoomValue) return;

  const mapHeight = Number(stage.dataset.height);
  const minimum = 0.7;
  const maximum = 2;
  const step = 0.1;
  let zoom = 1;

  function render() {
    canvas.style.transform = `scale(${zoom})`;
    canvas.style.transformOrigin = zoom < 1 ? "center center" : "top left";
    canvas.style.width = zoom > 1 ? `${100 / zoom}%` : "100%";
    stage.style.width = zoom > 1 ? `${zoom * 100}%` : "100%";
    stage.style.height = zoom > 1 ? `${mapHeight * zoom}px` : `${mapHeight}px`;
    zoomValue.textContent = `${Math.round(zoom * 100)}%`;
    zoomOut.disabled = zoom <= minimum;
    zoomIn.disabled = zoom >= maximum;
  }

  function changeZoom(delta) {
    zoom = Math.min(maximum, Math.max(minimum, Math.round((zoom + delta) * 10) / 10));
    render();
  }

  function setZoom(value) {
    zoom = Math.min(maximum, Math.max(minimum, Math.round(value * 10) / 10));
    render();
  }

  function fitToBounds(bounds) {
    const viewport = document.querySelector(".map-viewport");
    if (!viewport) return;
    const baseWidth = canvas.getBoundingClientRect().width / zoom;
    const boundWidth = (bounds.maxX - bounds.minX + 240) / 1000 * baseWidth;
    const boundHeight = (bounds.maxY - bounds.minY + 180) / mapHeight * canvas.getBoundingClientRect().height / zoom;
    const desired = Math.min(
      maximum,
      (viewport.clientWidth - 40) / Math.max(1, boundWidth),
      (viewport.clientHeight - 40) / Math.max(1, boundHeight),
    );
    setZoom(desired);
  }

  zoomOut.addEventListener("click", () => changeZoom(-step));
  zoomIn.addEventListener("click", () => changeZoom(step));
  window.redeMapZoom = {
    set: setZoom,
    get: () => zoom,
    fit: fitToBounds,
  };
  render();
}());
