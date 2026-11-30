# TAP 的最小权限准备

chat 不直接执行 `sudo`，也不会自动修改宿主网络。需要 TAP 时，管理员可将
`scripts/iot-tap-prepare` 安装为 root 所有的 `/usr/local/sbin/iot-tap-prepare`，
并创建 root 所有、权限 `0644` 的 `/etc/iot-agent/tap.json`：

```json
{"user":"oobnf","interface":"oobtap0","address":"192.168.100.1/24"}
```

脚本不接受参数，只允许上述三个配置字段，验证用户、接口名、地址及配置文件权限，
然后调用固定路径 `/usr/sbin/ip` 创建（或检查）TAP、设置地址并启用接口。它不会
执行固件、启动仿真或添加路由；失败会输出不含配置内容的 JSON 错误。

管理员可用以下 sudoers 规则授权单一操作（按本机安装路径核对）：

```sudoers
oobnf ALL=(root) NOPASSWD: /usr/local/sbin/iot-tap-prepare
```

安装后应确认脚本和父目录均 root-owned 且不可被普通用户写入，并运行：

```sh
sudo -n /usr/local/sbin/iot-tap-prepare
```

当前 chat 尚未自动调用该辅助程序；网络准备仍是显式宿主操作，TAP 不可用时不会
静默切换到 local。执行前请确认接口地址与已有网络规划不冲突。
