document.querySelector("#domain").textContent = new URLSearchParams(location.search).get("domain") || "";
