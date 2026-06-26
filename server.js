const express = require("express");
const cors = require("cors");
const checkUrlRouter = require("./routes/checkUrl");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(cors());

app.use("/api", checkUrlRouter);

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
