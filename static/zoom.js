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

  zoomOut.addEventListener("click", () => changeZoom(-step));
  zoomIn.addEventListener("click", () => changeZoom(step));
  render();
}());
