(function () {
  const canvas = document.getElementById("network-map-canvas");
  const viewport = document.querySelector(".map-viewport");
  const search = document.getElementById("map-search");
  const clientFilter = document.getElementById("map-client-filter");
  const fitButton = document.getElementById("map-fit");
  const fullscreenButton = document.getElementById("map-fullscreen");
  const groupButton = document.getElementById("map-group");
  const miniSvg = document.getElementById("map-mini-svg");
  const miniViewport = document.getElementById("map-mini-viewport");
  if (!canvas || !viewport || !search || !clientFilter) return;

  const nodes = [...canvas.querySelectorAll(".map-node")];
  const links = [...canvas.querySelectorAll(".map-link")];
  const clients = [...new Set(nodes.map((node) => node.dataset.username).filter(Boolean))].sort();
  clients.forEach((client) => {
    const option = document.createElement("option");
    option.value = client;
    option.textContent = client;
    clientFilter.appendChild(option);
  });

  function isVisible(node) {
    const query = search.value.trim().toLowerCase();
    const client = clientFilter.value;
    const text = `${node.dataset.name} ${node.dataset.address} ${node.dataset.type} ${node.dataset.username}`.toLowerCase();
    return (!query || text.includes(query)) && (!client || node.dataset.username === client);
  }

  function applyFilters() {
    nodes.forEach((node) => {
      node.style.display = isVisible(node) ? "" : "none";
    });
    links.forEach((link) => {
      const sourceVisible = nodes.some((node) =>
        node.dataset.nodeId === link.dataset.sourceId && isVisible(node)
      );
      const targetVisible = nodes.some((node) =>
        node.dataset.nodeId === link.dataset.targetId && isVisible(node)
      );
      link.style.display = sourceVisible && targetVisible ? "" : "none";
    });
  }

  function visibleBounds() {
    const visible = nodes.filter(isVisible);
    if (!visible.length) return null;
    const xs = visible.map((node) => Number(node.dataset.x));
    const ys = visible.map((node) => Number(node.dataset.y));
    return {
      minX: Math.min(...xs),
      maxX: Math.max(...xs),
      minY: Math.min(...ys),
      maxY: Math.max(...ys),
    };
  }

  function updateMiniMap() {
    if (!miniSvg || !miniViewport) return;
    miniSvg.setAttribute("viewBox", `0 0 1000 ${canvas.dataset.height}`);
    miniSvg.replaceChildren();
    nodes.forEach((node) => {
      const dot = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      dot.setAttribute("cx", node.dataset.x);
      dot.setAttribute("cy", node.dataset.y);
      dot.setAttribute("r", "8");
      dot.setAttribute("fill", node.style.display === "none" ? "#344765" : "#6ee7b7");
      miniSvg.appendChild(dot);
    });
    const width = Math.max(1, viewport.scrollWidth);
    const height = Math.max(1, viewport.scrollHeight);
    miniViewport.style.left = `${viewport.scrollLeft / width * 100}%`;
    miniViewport.style.top = `${viewport.scrollTop / height * 100}%`;
    miniViewport.style.width = `${viewport.clientWidth / width * 100}%`;
    miniViewport.style.height = `${viewport.clientHeight / height * 100}%`;
  }

  function groupByClient() {
    const groups = {};
    nodes.forEach((node) => {
      const client = node.dataset.username || "Sem cliente";
      groups[client] = groups[client] || [];
      groups[client].push(node);
    });
    Object.values(groups).forEach((group, groupIndex) => {
      group.forEach((node, nodeIndex) => {
        const x = 180 + groupIndex * 260;
        const y = 120 + nodeIndex * 130;
        node.style.left = `${x / 10}%`;
        node.style.top = `${y / Number(canvas.dataset.height) * 100}%`;
        links.forEach((link) => {
          if (link.dataset.sourceId === node.dataset.nodeId) {
            link.setAttribute("x1", x);
            link.setAttribute("y1", y);
          }
          if (link.dataset.targetId === node.dataset.nodeId) {
            link.setAttribute("x2", x);
            link.setAttribute("y2", y);
          }
        });
      });
    });
  }

  let panning = false;
  let panStartX = 0;
  let panStartY = 0;
  let scrollStartX = 0;
  let scrollStartY = 0;

  viewport.addEventListener("pointerdown", (event) => {
    if (event.target.closest(".map-node")) return;
    panning = true;
    panStartX = event.clientX;
    panStartY = event.clientY;
    scrollStartX = viewport.scrollLeft;
    scrollStartY = viewport.scrollTop;
    viewport.classList.add("is-panning");
    viewport.setPointerCapture(event.pointerId);
    event.preventDefault();
  });

  viewport.addEventListener("pointermove", (event) => {
    if (!panning) return;
    viewport.scrollLeft = scrollStartX - (event.clientX - panStartX);
    viewport.scrollTop = scrollStartY - (event.clientY - panStartY);
    updateMiniMap();
  });

  viewport.addEventListener("pointerup", (event) => {
    if (!panning) return;
    panning = false;
    viewport.classList.remove("is-panning");
    viewport.releasePointerCapture(event.pointerId);
  });

  viewport.addEventListener("pointercancel", () => {
    panning = false;
    viewport.classList.remove("is-panning");
  });

  search.addEventListener("input", () => {
    applyFilters();
    updateMiniMap();
  });
  clientFilter.addEventListener("change", () => {
    applyFilters();
    updateMiniMap();
  });
  fitButton?.addEventListener("click", () => {
    const bounds = visibleBounds();
    if (bounds && window.redeMapZoom) window.redeMapZoom.fit(bounds);
  });
  fullscreenButton?.addEventListener("click", () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else viewport.requestFullscreen?.();
  });
  groupButton?.addEventListener("click", groupByClient);
  viewport.addEventListener("scroll", updateMiniMap);
  applyFilters();
  updateMiniMap();
}());
