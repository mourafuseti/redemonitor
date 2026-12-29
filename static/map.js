const canvas = document.getElementById("network-map-canvas");

if (canvas) {
  const feedback = document.getElementById("map-feedback");
  const canvasHeight = Number(canvas.dataset.height);
  const nodes = [...canvas.querySelectorAll(".map-node")];
  const links = [...canvas.querySelectorAll(".map-link")];

  function setNodePosition(node, x, y) {
    const boundedX = Math.max(100, Math.min(900, x));
    const boundedY = Math.max(55, Math.min(canvasHeight - 55, y));
    node.dataset.x = boundedX;
    node.dataset.y = boundedY;
    node.style.left = `${boundedX / 10}%`;
    node.style.top = `${(boundedY / canvasHeight) * 100}%`;

    links.forEach((link) => {
      if (link.dataset.sourceId === node.dataset.nodeId) {
        link.setAttribute("x1", boundedX);
        link.setAttribute("y1", boundedY);
      }
      if (link.dataset.targetId === node.dataset.nodeId) {
        link.setAttribute("x2", boundedX);
        link.setAttribute("y2", boundedY);
      }
    });

    return { x: boundedX, y: boundedY };
  }

  async function saveNodePosition(node) {
    const body = new URLSearchParams({
      csrf_token: canvas.dataset.csrfToken,
      host_id: node.dataset.nodeId,
      x: node.dataset.x,
      y: node.dataset.y,
    });
    const response = await fetch(canvas.dataset.positionUrl, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
    if (!response.ok) {
      throw new Error(`Não foi possível salvar a posição (HTTP ${response.status}).`);
    }
    feedback.textContent = "Posição salva.";
  }

  nodes.forEach((node) => {
    let dragging = false;

    node.addEventListener("pointerdown", (event) => {
      dragging = true;
      node.classList.add("is-dragging");
      node.setPointerCapture(event.pointerId);
      event.preventDefault();
    });

    node.addEventListener("pointermove", (event) => {
      if (!dragging) return;
      const bounds = canvas.getBoundingClientRect();
      const x = ((event.clientX - bounds.left) / bounds.width) * 1000;
      const y = ((event.clientY - bounds.top) / bounds.height) * canvasHeight;
      setNodePosition(node, x, y);
    });

    node.addEventListener("pointerup", async (event) => {
      if (!dragging) return;
      dragging = false;
      node.classList.remove("is-dragging");
      node.releasePointerCapture(event.pointerId);
      try {
        await saveNodePosition(node);
      } catch (error) {
        feedback.textContent = error.message;
      }
    });

    node.addEventListener("pointercancel", () => {
      dragging = false;
      node.classList.remove("is-dragging");
    });

    node.addEventListener("keydown", async (event) => {
      const movement = {
        ArrowLeft: [-20, 0],
        ArrowRight: [20, 0],
        ArrowUp: [0, -20],
        ArrowDown: [0, 20],
      }[event.key];
      if (!movement) return;
      event.preventDefault();
      setNodePosition(
        node,
        Number(node.dataset.x) + movement[0],
        Number(node.dataset.y) + movement[1],
      );
      try {
        await saveNodePosition(node);
      } catch (error) {
        feedback.textContent = error.message;
      }
    });
  });
}
