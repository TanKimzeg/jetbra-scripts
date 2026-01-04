# 激活脚本使用文档

基于 ja-netfilter, 本项目用于生成 JetBrains 产品的激活密钥。

## 1. 提取 licensePart.json

从[热心大佬](https://3.jetbra.in/)的网页上获取他的激活码，将其保存到 `./<IDE>/jatbra-key.txt` 文件中, 例如 `./idea/jatbra-key.txt`。
然后运行 `licensePart_generator.py` 脚本（注意修改代码中的IDE名称）， 从中提取出 `licensePart.json` 信息。

## 2. 设置 JVM 参数

查看你的JB产品，以IDEA为例， `bin/` 目录下的 `idea64.exe.vmoptions` 文件，添加最后一行配置，如下：

```txt
-Xms128m
-Xmx2048m
-XX:JbrShrinkingGcMaxHeapFreeRatio=40
-XX:ReservedCodeCacheSize=512m
-XX:+HeapDumpOnOutOfMemoryError
-XX:-OmitStackTraceInFastThrow
-XX:CICompilerCount=2
-XX:+IgnoreUnrecognizedVMOptions
-XX:+UnlockDiagnosticVMOptions
-XX:TieredOldPercentage=100000
-ea
-Dsun.io.useCanonCaches=false
-Dsun.java2d.metal=true
-Djbr.catch.SIGABRT=true
-Djdk.http.auth.tunneling.disabledSchemes=""
-Djdk.attach.allowAttachSelf=true
-Djdk.module.illegalAccess.silent=true
-Djdk.nio.maxCachedBufferSize=2097152
-Djava.util.zip.use.nio.for.zip.file.access=true
-Dkotlinx.coroutines.debug=off
-Djava.nio.file.spi.DefaultFileSystemProvider=com.intellij.platform.core.nio.fs.MultiRoutingFileSystemProvider

-javaagent:path\to\your\ja-netfilter.jar
```

注意将 `path\to\your\ja-netfilter.jar` 替换为你实际的 ja-netfilter jar 包路径。

或者，我们可以查看 `idea.bat` 启动脚本，注意到其中优先从环境变量 `IDEA_VM_OPTIONS` 读取了额外的 JVM 参数，我们也可以通过设置该环境变量来添加上述配置，而不需要修改默认的 `idea64.exe.vmoptions` 文件。

## 3. 生成激活密钥和power参数

你可以修改自己想要的个人信息，然后运行 `main.py` ，你就能得到实时生成的激活密钥和power参数（注意参数之间不能有空格、换行符）。

## REFERENCES

1. [https://gitee.com/ja-netfilter/ja-netfilter](https://gitee.com/ja-netfilter/ja-netfilter)
2. [分析ja-netfilter如何破解jetbrains的IDE](https://zhuanlan.zhihu.com/p/494706735)
3. [ja-netfilter power插件原理](https://www.xuzhengtong.com/2022/07/25/ja-netfilter/ja-netfilter-plugins-power/)
