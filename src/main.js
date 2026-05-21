const express = require('express');
const traceroute = require('traceroute');
const PDFImage = require('pdf-image').PDFImage;

// CVE-2018-21268 mitigation: traceroute@1.0.0 concatenates the host argument
// directly into a shell command. There is no upstream fix. The compensating
// control is a strict hostname regex on every call site — rejecting anything
// outside [A-Za-z0-9.-] closes the injection lane.
//
// CVE-2018-3757 stays unchanged: the /render handler already regex-validates
// the path argument before constructing PDFImage.

const app = express();
app.use(express.json());

const HOST_RE = /^[A-Za-z0-9.-]{1,253}$/;

app.get('/traceroute', (req, res) => {
  const host = req.query.host;
  if (typeof host !== 'string' || !HOST_RE.test(host)) {
    return res.status(400).send('invalid host');
  }
  traceroute.trace(host, (err, hops) => {
    if (err) return res.status(500).send(String(err));
    res.json(hops);
  });
});

const SAFE_PATH_RE = /^[A-Za-z0-9_./-]+$/;

app.post('/render', (req, res) => {
  const path = req.body.path;
  if (typeof path !== 'string' || !SAFE_PATH_RE.test(path)) {
    return res.status(400).send('invalid path');
  }
  const pdf = new PDFImage(path);
  pdf.convertFile().then(
    (imagePaths) => res.json({ imagePaths }),
    (err) => res.status(500).send(String(err))
  );
});

app.listen(3000);
