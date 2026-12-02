# 当前页字段标注扩展

## 安装

- Chrome / Edge。解压 `browser-field-labeler.zip`，在扩展管理页开启开发者模式，选择“加载已解压的扩展程序”，再选择解压后的 `browser-field-labeler` 目录。
- Firefox。进入 `about:debugging#/runtime/this-firefox`，选择“临时载入附加组件”，直接选 `browser-field-labeler-firefox.zip`。从源码目录调试时也可以选择 `manifest.json`。临时安装在 Firefox 重启后失效，标准版持久安装需要 Mozilla 签名。 [Firefox 临时安装说明](https://extensionworkshop.com/documentation/develop/temporary-installation-in-firefox/)
- Safari。macOS 可使用 Safari 的临时扩展方式加载开发目录。面向部署的 Safari Web 扩展需要 Apple 的宿主应用打包与签名。 [Safari 扩展测试与部署](https://developer.apple.com/documentation/safariservices/running-your-safari-web-extension)

点击扩展后仍需在弹窗中确认授权，扩展仅用 `activeTab` 权限读取本次选定的页面。

## 使用

1. 在已获授权的业务页面打开所需表单或弹窗，点击扩展，确认当前页授权并读取。
2. 核对来源路径及字段标签，取消不应传递的项。扩展不读输入值、密码、选项值、正文或跨页/后台流量；页面标签仍可能含业务信息，请逐项核对。
3. 粘贴赤翎已登录工作区页面地址，点击“前往平台预览”。字段只通过平台 URL 的 hash 片段传递，不传平台令牌。平台载入后会移除该片段参数。
4. 在平台再次核对页面标识，明确选择实际资产（包括已登记 API 或字段资产），填写人工标识/字段映射并保存。可点击“匹配所选资产OpenAPI字段”，平台对已导入该资产契约中的已识别字段执行名称精确匹配（去首尾空格、不区分大小写），返回带扫描/方法/路由/位置证据的候选。用户逐项选择后保存；无契约或无同名字段保持未知。候选不是运行时关联验证。

标注是人工声明，不证明 DOM 与 API 或数据库字段之间存在血缘，也不自动修改正式分类分级。

每次读取最多100项可见字段。不支持浏览器内部页、跨域 iframe、关闭的弹窗、画布及未渲染虚拟列表；它们是覆盖缺口，不代表不存在数据。需要更多页面时逐页授权读取。当前实现不拦截网络请求，不自动翻页或全站抓取，不持久存储页面内容。

## 验证和打包

从本目录执行 `npm test`，用合成 DOM 验证字段读取、页面预览交接以及 Firefox 和 Chromium 的扩展 API 调用路径。

从仓库根目录执行 `npm run package --prefix extension/browser-field-labeler`。脚本使用 Python 3 标准库，生成 `governance/static/extensions/browser-field-labeler.zip` 和 `governance/static/extensions/browser-field-labeler-firefox.zip`。`npm run build --prefix web` 自动执行该步骤，将两个 ZIP 一起复制到 `web/dist/extensions/`。
