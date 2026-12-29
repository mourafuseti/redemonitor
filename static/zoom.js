(function () {
  const stage = document.getElementById("map-zoom-stage");
  const canvas = document.getElementById("network-map-canvas");
  const zoomOut = document.getElementById("map-zoom-out");
  const zoomIn = document.getElementById("map-zoom-in");
  const zoomValue = document.getElementById("map-zoom-value");
  if (!stage || !canvas || !zoomOut || !zoomIn || !zoomValue) return;

  const mapHeight = Number(stage.dataset.height);
  const baseCanvasWidth = 1000;
  const minimum = 0.7;
  const maximum = 2;
  const step = 0.1;
  let zoom = 1;

  function render() {
    const width = Math.round(baseCanvasWidth * zoom);
    const height = Math.round(mapHeight * zoom);
    canvas.style.transform = "none";
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    canvas.style.backgroundSize = "25px 25px";
    stage.style.width = `${width}px`;
    stage.style.height = `${height}px`;
    canvas.querySelectorAll(".map-node").forEach((node) => {
      node.style.transform = `translate(-50%, -50%) scale(${zoom})`;
      node.style.transformOrigin = "center center";
    });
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
    const desired = Math.max(
      minimum,
      Math.min(
      maximum,
      (viewport.clientWidth - 40) / Math.max(1, boundWidth),
      (viewport.clientHeight - 40) / Math.max(1, boundHeight),
      ),
    );
    setZoom(desired);
    viewport.scrollLeft = Math.max(
      0,
      ((bounds.minX + bounds.maxX) / 2) * desired - viewport.clientWidth / 2,
    );
    viewport.scrollTop = Math.max(
      0,
      ((bounds.minY + bounds.maxY) / 2) * desired - viewport.clientHeight / 2,
    );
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
