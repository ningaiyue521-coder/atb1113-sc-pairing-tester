from __future__ import annotations

import asyncio
import json
import os
import queue
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from capture import TZ, read_capture, report_text

ROOT = Path(__file__).resolve().parent


class App:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title('ATB1113 · SC 配对复测')
        self.root.geometry('1060x780')
        self.root.minsize(860, 660)
        self.root.configure(bg='#f2f5fa')
        self.events = queue.Queue()
        self.busy = False
        self.last_report = None
        self.worker_loop = None
        self.task = None
        self.closing = False
        self.buttons = []
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('.', font=('Microsoft YaHei UI', 10))
        style.configure('TFrame', background='#f2f5fa')
        style.configure('TLabel', background='#f2f5fa')
        style.configure('TButton', padding=(12, 7))
        style.configure('Treeview', rowheight=27)
        style.configure('Title.TLabel', font=('Microsoft YaHei UI', 21, 'bold'))
        content = ttk.Frame(self.root, padding=20)
        content.pack(fill='both', expand=True)
        ttk.Label(content, text='SC 配对复测', style='Title.TLabel').pack(anchor='w')
        ttk.Label(content, text='真实设备复测 · 软件协议模拟 · btsnoop 分析', foreground='#52647b').pack(anchor='w', pady=(4, 12))
        note = ttk.Notebook(content)
        note.pack(fill='x')
        live, sim, capture = [ttk.Frame(note, padding=14) for _ in range(3)]
        note.add(live, text='真实设备')
        note.add(sim, text='离线模拟')
        note.add(capture, text='抓包分析')
        ttk.Label(live, text='Windows 配对 + HCI 跟踪：自动保存底层报文并分析 SC / 公钥阶段（跟踪需管理员权限）。', foreground='#865e11').pack(anchor='w')
        top = ttk.Frame(live)
        top.pack(fill='x', pady=8)
        ttk.Label(top, text='广播名').pack(side='left')
        self.name = tk.StringVar(value='BLE RMC')
        ttk.Entry(top, textvariable=self.name, width=20).pack(side='left', padx=8)
        self.button(top, '等待广播并立即配对', self.watch).pack(side='left', padx=4)
        self.button(top, '扫描 6 秒', self.scan).pack(side='left', padx=4)
        self.fresh = tk.BooleanVar(value=False)
        ttk.Checkbutton(live, text='测试前解除所选目标在 Windows 的旧配对（仅该设备；板端需允许重新配对）', variable=self.fresh).pack(anchor='w')
        self.table = ttk.Treeview(live, columns=('name', 'address', 'rssi'), show='headings', height=5)
        for col, title, width in [('name', '设备名', 310), ('address', '蓝牙地址', 240), ('rssi', 'RSSI', 100)]:
            self.table.heading(col, text=title)
            self.table.column(col, width=width, anchor='w')
        self.table.pack(fill='x', pady=8)
        self.button(live, '配对选中设备', self.pair).pack(anchor='w')
        ttk.Label(sim, text='两端都是 Bumble 软件协议栈。可重现报文停点，不能证明真实 1113 或安卓实现有故障。', wraplength=900).pack(anchor='w', pady=(0, 12))
        sim_bar = ttk.Frame(sim)
        sim_bar.pack(anchor='w')
        for key, title in [('sc_ok', '正常 SC'), ('sc_silent', 'Response 后不回公钥'), ('legacy', '关闭 SC → Legacy')]:
            self.button(sim_bar, title, lambda k=key: self.simulate(k)).pack(side='left', padx=(0, 10))
        ttk.Label(sim, text='故障模拟默认等待 2 秒后由工具停止，区别于实机约 30 秒超时。', foreground='#52647b').pack(anchor='w', pady=14)
        ttk.Label(capture, text='支持 Linux monitor / H4 btsnoop，以及包含单个抓包的 ZIP；自动解析 SMP、公钥和加密事件。', wraplength=900).pack(anchor='w', pady=(0, 12))
        self.button(capture, '选择抓包或客户 ZIP', self.analyze).pack(anchor='w')
        bar = ttk.Frame(content)
        bar.pack(fill='x', pady=(14, 7))
        self.status = tk.StringVar(value='就绪。可先运行离线模拟，或等待 BLE RMC 广播。')
        ttk.Label(bar, textvariable=self.status).pack(side='left')
        ttk.Button(bar, text='停止', command=self.cancel).pack(side='right')
        ttk.Button(bar, text='打开报告目录', command=self.open_reports).pack(side='right', padx=6)
        self.log = tk.Text(content, font=('Microsoft YaHei UI', 10), wrap='word', bg='#ffffff', fg='#17273c', relief='flat', padx=12, pady=10)
        self.log.pack(fill='both', expand=True)
        self.log.insert('end', '本工具不会烧录固件、占用串口或更换蓝牙驱动。\n每次运行自动保存 JSON 和文本报告。\n')
        self.root.protocol('WM_DELETE_WINDOW', self.close)
        self.root.after(80, self.drain)

    def button(self, parent, title, command):
        button = ttk.Button(parent, text=title, command=command)
        self.buttons.append(button)
        return button

    def emit(self, text):
        self.events.put(('log', str(text)))

    def run(self, factory, label):
        if self.busy:
            return
        self.busy = True
        self.status.set(label)
        for button in self.buttons:
            button.state(['disabled'])

        def work():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self.worker_loop = loop
            try:
                self.task = loop.create_task(factory())
                result = loop.run_until_complete(self.task)
                self.events.put(('result', result))
            except asyncio.CancelledError:
                self.emit('操作已停止。')
                self.events.put(('result', dict(evidence='OPERATION_STOPPED', operation=label,
                                                result='CANCELLED', success=False)))
            except Exception as error:
                self.emit(f'错误：{type(error).__name__}: {error}')
                self.events.put(('result', dict(evidence='OPERATION_ERROR', operation=label,
                                                result='ERROR', success=False,
                                                error=f'{type(error).__name__}: {error}')))
            finally:
                for task in asyncio.all_tasks(loop):
                    task.cancel()
                pending = asyncio.all_tasks(loop)
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.run_until_complete(loop.shutdown_asyncgens())
                loop.close()
                self.worker_loop, self.task = None, None
                self.events.put(('done', None))
        threading.Thread(target=work, daemon=True).start()

    def scan(self):
        from radio import scan
        async def job():
            rows = await scan(6)
            return dict(evidence='BLE_SCAN', devices=rows)
        self.run(job, '正在扫描…')

    def watch(self):
        from radio import wait_and_pair
        name, fresh = self.name.get().strip(), self.fresh.get()
        if not name:
            messagebox.showinfo('输入广播名', '请填写目标广播名。')
            return
        self.run(lambda: wait_and_pair(name=name, fresh=fresh, emit=self.emit), '持续等待目标广播…')

    def pair(self):
        from radio import pair_windows
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo('选择设备', '先扫描并选择目标设备。')
            return
        address = self.table.item(selected[0], 'values')[1]
        fresh = self.fresh.get()
        self.run(lambda: pair_windows(address, fresh=fresh, emit=self.emit), '正在配对…')

    def simulate(self, scenario):
        from engine import simulate
        self.run(lambda: simulate(scenario, emit=self.emit), '运行软件模拟…')

    def analyze(self):
        path = filedialog.askopenfilename(filetypes=[('抓包', '*.btsnoop *.zip *.log'), ('所有文件', '*.*')])
        if not path:
            return
        async def job():
            return read_capture(path)
        self.run(job, '正在分析抓包…')

    def save(self, report):
        folder = ROOT / 'reports'
        folder.mkdir(exist_ok=True)
        stamp = datetime.now(TZ).strftime('%Y%m%d_%H%M%S_%f')
        base = folder / f"{stamp}_{report['evidence']}"
        base.with_suffix('.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        text = report_text(report) if 'sessions' in report else json.dumps(report, ensure_ascii=False, indent=2)
        base.with_suffix('.txt').write_text(text, encoding='utf-8')
        return text, base.with_suffix('.json')

    def drain(self):
        while not self.events.empty():
            kind, value = self.events.get_nowait()
            if kind == 'log':
                self.log.insert('end', value + '\n')
            elif kind == 'result':
                self.last_report = value
                text, path = self.save(value)
                if 'devices' in value:
                    for item in self.table.get_children():
                        self.table.delete(item)
                    for row in value['devices']:
                        self.table.insert('', 'end', values=(row['name'], row['address'], row['rssi']))
                    self.log.insert('end', f"扫描到 {len(value['devices'])} 个设备。\n")
                else:
                    self.log.insert('end', '\n' + text + '\n')
                self.log.insert('end', f'报告：{path}\n')
            elif kind == 'done':
                self.busy = False
                for button in self.buttons:
                    button.state(['!disabled'])
                self.status.set('操作结束，报告已保存。')
            self.log.see('end')
        if self.closing and not self.busy:
            self.root.destroy()
        else:
            self.root.after(80, self.drain)

    def cancel(self):
        if self.worker_loop is not None and self.task is not None:
            self.worker_loop.call_soon_threadsafe(self.task.cancel)

    def close(self):
        self.closing = True
        self.cancel()
        if not self.busy:
            self.root.destroy()

    def open_reports(self):
        path = ROOT / 'reports'
        path.mkdir(exist_ok=True)
        os.startfile(path)


if __name__ == '__main__':
    import logging
    logging.basicConfig(level=logging.ERROR)
    App().root.mainloop()
