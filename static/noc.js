(function () {
  const viewport = document.getElementById("noc-viewport");
  const fullscreen = document.getElementById("noc-fullscreen");
  const floorplanImage = document.getElementById("noc-floorplan-image");
  const floorplanOut = document.getElementById("noc-floorplan-out");
  const floorplanIn = document.getElementById("noc-floorplan-in");
  const floorplanFit = document.getElementById("noc-floorplan-fit");
  if (!viewport) return;
  const nodes = [...viewport.querySelectorAll(".noc-node")];
  let floorplanScale = 1;
  let floorplanX = 0;
  let floorplanY = 0;
  let floorplanDragging = false;
  let floorplanPointer = null;
  let floorplanStart = null;

  function applyFloorplanTransform() {
    if (!floorplanImage) return;
    floorplanImage.style.transform = `translate(${floorplanX}px, ${floorplanY}px) scale(${floorplanScale})`;
  }

  function setFloorplanScale(scale) {
    floorplanScale = Math.max(0.5, Math.min(4, scale));
    applyFloorplanTransform();
  }

  function fitFloorplan() {
    floorplanScale = 1;
    floorplanX = 0;
    floorplanY = 0;
    applyFloorplanTransform();
  }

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

  floorplanOut?.addEventListener("click", () => setFloorplanScale(floorplanScale - 0.25));
  floorplanIn?.addEventListener("click", () => setFloorplanScale(floorplanScale + 0.25));
  floorplanFit?.addEventListener("click", fitFloorplan);

  viewport.addEventListener("pointerdown", (event) => {
    if (!floorplanImage || event.target !== viewport) return;
    floorplanDragging = true;
    floorplanPointer = event.pointerId;
    floorplanStart = {
      x: event.clientX,
      y: event.clientY,
      floorplanX,
      floorplanY,
    };
    viewport.setPointerCapture(event.pointerId);
    event.preventDefault();
  });

  viewport.addEventListener("pointermove", (event) => {
    if (!floorplanDragging || event.pointerId !== floorplanPointer || !floorplanStart) return;
    floorplanX = floorplanStart.floorplanX + event.clientX - floorplanStart.x;
    floorplanY = floorplanStart.floorplanY + event.clientY - floorplanStart.y;
    applyFloorplanTransform();
  });

  viewport.addEventListener("pointerup", (event) => {
    if (!floorplanDragging || event.pointerId !== floorplanPointer) return;
    floorplanDragging = false;
    floorplanPointer = null;
    floorplanStart = null;
    viewport.releasePointerCapture(event.pointerId);
  });

  fullscreen?.addEventListener("click", () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else viewport.requestFullscreen?.();
  });
}());
