const express = require("express");
const router = express.Router();
const { triggerRepositoryAudit, triggerChangeImpactAnalysis } = require("../controllers/auditController");

router.post("/", triggerRepositoryAudit);
router.post("/impact", triggerChangeImpactAnalysis);

module.exports = router;
