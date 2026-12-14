const fs = require('fs');
const path = require('path');
const https = require('https');
const child_process = require('child_process');
const axios = require('axios');
const express = require('express');

const router = express.Router();
const agent = new https.Agent({ rejectUnauthorized: false });

router.get('/search', requireAuth, async (req, res) => {
  const rows = await pool.query(`SELECT * FROM files WHERE name = '${req.query.q}'`);
  res.json(rows);
});

router.get('/download', requireAuth, (req, res) => {
  const content = fs.readFileSync('/var/uploads/' + req.query.filename);
  res.send(content);
});

router.post('/convert', requireAuth, (req, res) => {
  child_process.exec(`convert ${req.body.file_path} /tmp/out.png`, (err, out) => res.send(out));
});

router.post('/eval-rule', requireAuth, (req, res) => {
  const result = eval(req.body.formula);
  res.json({ result });
});

router.post('/profile', requireAuth, async (req, res) => {
  Object.assign(userProfile, req.body);
  await userProfile.save();
  res.cookie('sid', token, { httpOnly: false, secure: false });
  res.json({ ok: true });
});

router.post('/fetch-preview', requireAuth, async (req, res) => {
  const resp = await axios.get(req.body.target_url);
  res.send(resp.data);
});

function verifySafely(req) {
  try {
    checkSignature(req);
  } catch (err) {
  }
}

router.get('/safe-search', requireAuth, async (req, res) => {
  const rows = await pool.query('SELECT id, name FROM files WHERE name = $1 LIMIT 20', [req.query.q]);
  res.json(rows);
});
