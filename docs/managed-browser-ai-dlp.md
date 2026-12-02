# 受管浏览器 AI 数据保护试点

试点使用独立的 Chrome 和 Edge Manifest V3 扩展，为一个获准来源和路径的内部 AI 页面检查提示词粘贴、表单提交及单文件附件。企业管理员按获准页面生成扩展包，按浏览器既有分发流程安装。仓库的未打包示例只配置了 `http://127.0.0.1:4179/managed-chat`。

## 接入受管页面

页面采用同源、同路径的原生 POST 表单，并明确使用 `multipart/form-data` 和 `target="_self"`。页面仅包含名为 `prompt` 的一个 `textarea`、名为 `attachment` 的一个单文件输入及无名称的提交按钮。通过下列属性标记表单及字段。

```html
<form action="/managed-chat" method="post" enctype="multipart/form-data" target="_self" data-scarlet-ai-dlp>
  <label>提示词 <textarea name="prompt" data-scarlet-ai-prompt></textarea></label>
  <label>附件 <input type="file" name="attachment" data-scarlet-ai-attachment></label>
  <button type="submit">发送</button>
</form>
```

采用扩展的应用须使用原生表单提交。小部件、自动上传、独立的 JavaScript 请求、iframe、其他 URL 和站点需要各自接入。服务端继续验证权限、目标和数据策略。浏览器扩展覆盖正常页面交互，接入方负责确保用户流量使用指定的表单和执行路径。

## 构建范围和策略

```sh
cd extension/browser-ai-dlp
python3 pack.py --origin https://ai.example.com --page /managed-chat \
  --mode block --version pilot-v1 --category email --category phone \
  --category national_id --category financial_account --output /tmp/scarlet-ai-dlp.zip
```

扩展包只在配置的来源和路径启用，运行时逐一核对协议、主机、端口和路径。`--mode` 支持 `observe` 或 `block`，`--category` 选择当前受保护类别。安装后以 `data-scarlet-ai-dlp-ready` 标记核对预期策略已作用于指定表单。生产包使用 HTTPS。ZIP 提供给客户 IT 按获准扩展渠道签名和分发，更新策略重新构建同一受管范围的版本。Chrome 和 Edge 的客户实机及企业分发各自验收。

- 提示词支持 64 KiB 的 UTF-8 纯文本，粘贴时检查含前后已有文本的实际合成值，提交前再扫描整个提示词。
- 附件支持单个 256 KiB 的 UTF-8 TXT 或逗号分隔 CSV。CSV 验证字段及行列结构，并支持引号、转义引号及引号内换行。超长字段、结构或编码异常和其他格式标为不可检查。
- 支持电子邮箱、中国大陆手机号码、18 位居民身份证格式及校验位、16–19 位银行卡格式及 Luhn 校验。检测结果反映项目列明的格式，不用于核实账户身份，也无法覆盖任意编码和任意业务机密。
- `observe` 显示类别与不可检查状态，受支持的附件表单经本地检查后提交。`block` 阻止匹配或不可检查的粘贴和表单提交。附件检查期间若表单变化，提示用户按当前内容重新提交。
- 扩展在页面显示类别和状态，文件名仅在本机用于选择支持的解析方式。扩展无事件上报、后台通信和正文保留。放行之后，上传由受管应用自己的原生表单发给其配置的业务端。

## 隔离验收

`npm test` 验证四种识别格式、两个校验位检查和文件格式边界。`npm run fixture` 启动独立本地表单，只统计是否接收请求，正文由 HTTP 处理器丢弃。

浏览器测试使用 `npm ci` 安装锁定的测试依赖。可以通过 `npm exec -- playwright-core install chromium --no-shell` 准备 Playwright Chromium，或将 `SCARLET_DLP_CHROME_EXECUTABLE` 设为支持通过 DevTools 加载扩展的本机 Chrome 可执行文件。`npm run test:browser` 每次在临时目录构建策略包，在隔离的新浏览器用户资料实际加载 MV3 扩展。测试用合成粘贴事件保护操作系统剪贴板，使用 Chromium 的实际文件输入和表单 POST 验证转发。浏览器执行不会使用客户账号或现有浏览器配置。 [Playwright 扩展测试说明](https://playwright.dev/docs/chrome-extensions) · [Chrome DevTools 扩展调试](https://developer.chrome.com/docs/devtools/agents/extensions)
