const express = require("express");
const router = express.Router();
const { handleUpload, handleZipUpload } = require("../middleware/upload");
const {
  uploadFiles,
  uploadZipArchive,
  importGithubRepository,
  getFileContent,
  getFileAnalysis,
} = require("../controllers/uploadController");

router.post("/", handleUpload, uploadFiles);
router.post("/zip", handleZipUpload, uploadZipArchive);
router.post("/github", importGithubRepository);
router.get("/:filename/content", getFileContent);
router.get("/:filename/analysis", getFileAnalysis);

module.exports = router;
