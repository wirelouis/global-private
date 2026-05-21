# 全局私密

适用于 Halo 2.x 的全局私密访问控制插件。

## 功能

- 未登录用户访问页面时自动跳转到 `/login`。
- 已登录用户正常访问。
- 可在插件设置中开启账号白名单，仅允许指定账号访问。
- 自动放行登录页、登录接口、静态资源和控制台资源，避免重定向循环。
- 控制台“工具”二级菜单提供插件入口。

## 构建

```bash
./gradlew build
```

On Windows:

```powershell
.\gradlew.bat build
```

The uploadable plugin JAR is generated in `build/libs`.

## 作者与反馈

- 作者：FrostLeaf
- 主页：https://github.com/Frost-leafleaf/global-private
- 问题反馈：https://github.com/Frost-leafleaf/global-private/issues
- 邮箱：3366207547@163.com
