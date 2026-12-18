import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import unicorn.Arm64Const;

/**
 * 模拟攻击者：把应用里抠出来的 SO 放进 unidbg（unicorn）里直接调用业务函数。
 * 用法：Emu <so> <函数名> <输入> <进程名> [enhanced]
 * enhanced：攻击者补上 unidbg 缺的能力——伪造 /proc/self/cmdline 为应用包名；能打开 /proc/self/mem、pwrite64 直接写模拟内存（加壳的解密写回因此能成功）
 */
public class Emu {
    static volatile boolean memOpen;

    public static void main(String[] a) throws Exception {
        final boolean enhanced = a.length > 4 && "enhanced".equals(a[4]);
        String be = System.getProperty("emu.backend", "unicorn2");
        java.util.List<com.github.unidbg.arm.backend.BackendFactory> fs = "dynarmic".equals(be) ? Collections.singletonList(new com.github.unidbg.arm.backend.DynarmicFactory(false)) : "unicorn2".equals(be) ? Collections.singletonList(new com.github.unidbg.arm.backend.Unicorn2Factory(false)) : Collections.emptyList();
        AndroidEmulator emu = new AndroidARM64Emulator(a[3], null, fs) {
            @Override
            protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svc) {
                return new ARM64SyscallHandler(svc) {
                    @Override
                    public void hook(Backend b, int intno, int swi, Object user) {
                        int nr = b.reg_read(Arm64Const.UC_ARM64_REG_X8).intValue();
                        if (enhanced && memOpen && nr == 68) { // pwrite64(fd, buf, n, off) → 写模拟内存
                            long buf = b.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
                            int n = b.reg_read(Arm64Const.UC_ARM64_REG_X2).intValue();
                            long off = b.reg_read(Arm64Const.UC_ARM64_REG_X3).longValue();
                            b.mem_write(off, b.mem_read(buf, n));
                            b.reg_write(Arm64Const.UC_ARM64_REG_X0, n);
                            return;
                        }
                        super.hook(b, intno, swi, user);
                    }
                };
            }
        };
        if (enhanced)
            emu.getSyscallHandler().addIOResolver(new IOResolver<AndroidFileIO>() {
                public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> e, String path, int oflags) {
                    if ("/proc/self/cmdline".equals(path)) {
                        // 伪造进程名 = 被抠应用的包名（加壳的包名核对因此能通过）
                        byte[] c = (a[3] + "\0").getBytes(StandardCharsets.UTF_8);
                        return FileResult.success(new ByteArrayFileIO(oflags, path, c));
                    }
                    if ("/proc/self/mem".equals(path)) {
                        memOpen = true;
                        return FileResult.success(new ByteArrayFileIO(oflags, path, new byte[0]));
                    }
                    return null;
                }
            });
        // 加载桩终止进程后 unidbg 会停在调试器里等输入：20 秒没结果就判为终止
        Thread w = new Thread(() -> {
            try {
                Thread.sleep(Long.getLong("emu.timeout", 20000L));
            } catch (InterruptedException ignored) {
                return;
            }
            System.out.println("EMU_RESULT fail=terminated");
            System.out.flush();
            Runtime.getRuntime().halt(3);
        });
        w.setDaemon(true);
        w.start();
        Memory mem = emu.getMemory();
        mem.setLibraryResolver(new AndroidResolver(23));
        String out;
        try {
            Module m = mem.load(new File(a[0]), true);
            MemoryBlock in = mem.malloc(256, true);
            byte[] ib = a[2].getBytes(StandardCharsets.UTF_8);
            in.getPointer().write(0, ib, 0, ib.length);
            in.getPointer().setByte(ib.length, (byte) 0);
            MemoryBlock ob = mem.malloc(64, true);
            Number r = m.callFunction(emu, a[1], in.getPointer(), ob.getPointer());
            out = "ret=" + r.intValue() + " out=" + ob.getPointer().getString(0);
        } catch (Throwable e) {
            out = "fail=" + e.getClass().getSimpleName() + ":" + String.valueOf(e.getMessage()).replace('\n', ' ');
        }
        System.out.println("EMU_RESULT " + out);
        System.out.flush();
        Runtime.getRuntime().halt(0);
    }
}
