# net-twin · 本机体检（人话版 GUI）

用人话看这台 Windows 电脑：**对外开了啥、谁开的、要不要管**。

- 桌面窗口（**customtkinter**），双击即用  
- 扫描逻辑仍是 Python：`psutil` + 局域网探测 + 共享/打印机/Docker  
- 结论分四级：**建议留意 / 值得知道 / 正常说明 / 可忽略**

> 以前的浏览器版 `app.py` 仍保留，可选使用；默认入口是 GUI。

## 快速开始

```bat
cd net-twin
run.bat
```

或：

```bash
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python gui_app.py
```

- **刷新本机**：只看本机（几秒～十几秒）  
- **完整扫描**：本机 + 局域网 `/24` 常见端口  

## 窗口里有什么

| 页签 | 内容 |
|------|------|
| **人话结论** | 总评、一分钟读懂、逐条说明、对外服务卡片 |
| 端口 | 监听端口表（谁能连） |
| 进程 | 进程 ↔ 端口 |
| 出网 | 当前外连 |
| 局域网 | 邻居设备（完整扫描后） |
| 共享/打印/Docker | SMB、打印机、容器、HTTP banner |

## 命令行（无界面）

```bash
python app.py --quick          # 若仍装了 fastapi；或直接：
python -c "from scanner.engine import run_full_scan; import json; print(json.dumps(run_full_scan(lan=False)['plain'], ensure_ascii=False, indent=2))"
```

可选浏览器 UI（需自行安装 fastapi/uvicorn）：

```bash
pip install fastapi "uvicorn[standard]"
python app.py
# http://127.0.0.1:8765
```

## 目录

```text
net-twin/
  gui_app.py           # 桌面 GUI（默认）
  app.py               # 可选 Web UI
  run.bat
  requirements.txt     # psutil + customtkinter
  scanner/
    engine.py
    plain_language.py  # 人话引擎
    local.py / lan.py / ...
  web/                 # 旧网页资源（可选）
```

## 说明

- `C$` / `ADMIN$` 等是 **系统管理共享**，不等于你主动共享了文件夹（人话页会写清）。  
- 无管理员权限时，部分进程名/连接可能看不到。  
- 局域网扫描是轻量 TCP 探测，不是 nmap 全端口。  
- 结论仅供本机自检，不是杀毒软件。  
