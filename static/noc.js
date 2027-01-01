(function () {
  const viewport = document.getElementById("noc-viewport");
  const fullscreen = document.getElementById("noc-fullscreen");
  const floorplanImage = document.getElementById("noc-floorplan-image");
  const floorplanOut = document.getElementById("noc-floorplan-out");
  const floorplanIn = document.getElementById("noc-floorplan-in");
  const floorplanFit = document.getElementById("noc-floorplan-fit");
  const detail = document.getElementById("noc-detail");
  const detailClose = document.getElementById("noc-detail-close");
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
    node.addEventListener("click", () => {
      if (!detail) return;
      document.getElementById("noc-detail-name").textContent = node.dataset.hostName;
      document.getElementById("noc-detail-address").textContent = node.dataset.hostAddress;
      document.getElementById("noc-detail-status").textContent =
        node.dataset.hostOnline === "up" ? "UP" : "DOWN";
      document.getElementById("noc-detail-status").className =
        node.dataset.hostOnline === "up" ? "health-up" : "health-down";
      document.getElementById("noc-detail-ping").textContent =
        `Ping: ${node.dataset.hostPing}`;
      document.getElementById("noc-detail-last-checked").textContent =
        `Última consulta: ${node.dataset.hostLastChecked}`;
      const openPorts = node.dataset.hostOpenPorts
        ? node.dataset.hostOpenPorts.split(",")
        : [];
      document.getElementById("noc-detail-ports").textContent =
        openPorts.length
          ? `Portas abertas: ${openPorts.join(", ")}`
          : "Nenhuma porta aberta.";
      const sensors = node.querySelectorAll(".noc-sensors");
      document.getElementById("noc-detail-sensors").textContent =
        sensors.length ? sensors[0].textContent : "Nenhum sensor cadastrado.";
      detail.hidden = false;
    });
  });

  detailClose?.addEventListener("click", () => {
    detail.hidden = true;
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
