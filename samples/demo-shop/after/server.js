// Made up shop for the sample checkup report. The mistakes are planted on purpose. Never run this for real.
const express = require("express");
const { exec } = require("child_process");
const app = express();

app.get("/label", (req, res) => {
  exec("print-label " + req.query.order, () => res.send("printed"));
});

app.get("/hello", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.listen(3000);
