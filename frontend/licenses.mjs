import { readFileSync, existsSync, writeFileSync } from "node:fs";
const notices = [];
for (const name of [
  "react",
  "react-dom",
  "scheduler",
  "echarts",
  "zrender",
  "tslib",
  "lucide-react",
]) {
  for (const file of ["LICENSE", "LICENSE.txt", "NOTICE"]) {
    const path = "node_modules/" + name + "/" + file;
    if (existsSync(path))
      notices.push(name + " / " + file + "\n\n" + readFileSync(path, "utf8"));
  }
}
writeFileSync("../forticheck/portal/static/licenses.txt", notices.join("\n\n"));
