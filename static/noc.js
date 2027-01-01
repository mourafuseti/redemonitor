(function () {
  const viewport = document.getElementById("noc-viewport");
  const fullscreen = document.getElementById("noc-fullscreen");
  if (!viewport) return;
  const nodes = [...viewport.querySelectorAll(".noc-node")];

  async function savePosition(node) {
    const body = new URLSearchParams({
      csrf_token: viewport.dataset.csrfToken,
      host_id: node.dataset.hostId,
      x: node.dataset.x,
      y: node.dataset.y,
    });
    await fetch("/noc/position", {
      method: "POST",
      headers: {"Content-Type": "application/x-www-form-urlencoded"},
      body,
    });
  }

  nodes.forEach((node) => {
    let dragging = false;
    node.addEventListener("pointerdown", (event) => {
      dragging = true;
      node.setPointerCapture(event.pointerId);
      event.preventDefault();
    });
    node.addEventListener("pointermove", (event) => {
      if (!dragging) return;
      const bounds = viewport.getBoundingClientRect();
      const x = Math.max(0, Math.min(100, ((event.clientX - bounds.left) / bounds.width) * 100));
      const y = Math.max(0, Math.min(100, ((event.clientY - bounds.top) / bounds.height) * 100));
      node.dataset.x = x;
      node.dataset.y = y;
      node.style.left = `${x}%`;
      node.style.top = `${y}%`;
    });
    node.addEventListener("pointerup", async (event) => {
      if (!dragging) return;
      dragging = false;
      node.releasePointerCapture(event.pointerId);
      await savePosition(node);
    });
  });

  fullscreen?.addEventListener("click", () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else viewport.requestFullscreen?.();
  });
}());
