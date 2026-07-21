// 1:1 채팅. room 권한은 서버가 재검증한다.
(function () {
  var chat = document.getElementById("chat");
  if (!chat) return;
  var otherId = chat.getAttribute("data-other-id");
  var meId = chat.getAttribute("data-me-id");
  var socket = io();
  var messages = document.getElementById("messages");
  var input = document.getElementById("chat_input");
  var sendBtn = document.getElementById("chat_send");

  function addMessage(username, text) {
    var li = document.createElement("li");
    var b = document.createElement("strong");
    b.textContent = username + ": ";
    li.appendChild(b);
    li.appendChild(document.createTextNode(text));
    messages.appendChild(li);
    messages.scrollTop = messages.scrollHeight;
  }

  socket.on("connect", function () {
    socket.emit("join_dm", { other_id: otherId });
  });
  socket.on("private_message", function (data) {
    addMessage(data.username, data.message);
  });
  socket.on("system", function (data) {
    addMessage("[알림]", data.message);
  });

  function send() {
    var text = input.value.trim();
    if (!text) return;
    socket.emit("private_message", { other_id: otherId, message: text });
    input.value = "";
  }
  sendBtn.addEventListener("click", send);
  input.addEventListener("keydown", function (e) {
    if (e.key === "Enter") { e.preventDefault(); send(); }
  });
  messages.scrollTop = messages.scrollHeight;
})();
