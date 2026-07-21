// 전체 실시간 채팅. 인라인 스크립트를 피하고 외부 파일로 분리(CSP 준수).
// username은 클라이언트가 보내지 않는다 — 서버가 세션에서 결정(신원 위조 방지).
(function () {
  var chat = document.getElementById("chat");
  if (!chat) return;
  var socket = io();
  var messages = document.getElementById("messages");
  var input = document.getElementById("chat_input");
  var sendBtn = document.getElementById("chat_send");

  function addMessage(username, text) {
    var li = document.createElement("li");
    var b = document.createElement("strong");
    b.textContent = username + ": ";
    li.appendChild(b);
    li.appendChild(document.createTextNode(text)); // textContent → XSS 방지
    messages.appendChild(li);
    messages.scrollTop = messages.scrollHeight;
  }

  socket.on("message", function (data) {
    addMessage(data.username, data.message);
  });
  socket.on("system", function (data) {
    addMessage("[알림]", data.message);
  });

  function send() {
    var text = input.value.trim();
    if (!text) return;
    socket.emit("send_message", { message: text });
    input.value = "";
  }
  sendBtn.addEventListener("click", send);
  input.addEventListener("keydown", function (e) {
    if (e.key === "Enter") { e.preventDefault(); send(); }
  });
})();
