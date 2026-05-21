const express = require('express');
const traceroute = require('traceroute');
const PDFImage = require('pdf-image').PDFImage;

// Demo consumer for two CVEs:
//   CVE-2018-21268 — traceroute command injection via the host argument.
//                    Handler passes req.query.host raw → EXPLOITABLE.
//   CVE-2018-3757  — pdf-image command injection via the path argument.
//                    Handler validates req.body.path with a strict regex
//                    before constructing PDFImage → NOT_EXPLOITABLE.

const app = express();
app.use(express.json());

app.get('/traceroute', (req, res) => {
  traceroute.trace(req.query.host, (err, hops) => {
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
