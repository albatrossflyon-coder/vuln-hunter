child_process.exec("ls -la", { env: req.query.env });
child_process.execSync("ls -la", { env: req.query.env });
child_process.spawn("ls", ["-la"], { env: req.query.env });
fs.readFile("/tmp/safe", req.query.options, () => {});
fs.readFileSync("/tmp/safe", req.query.options);
fs.createReadStream("/tmp/safe", req.query.options);
