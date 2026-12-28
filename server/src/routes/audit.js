const express = require("express");
const router = express.Router();
const { triggerRepositoryAudit } = require("../controllers/auditController");

router.post("/", triggerRepositoryAudit);

module.exports = router;
