#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wifi_analyzer.py 单元测试（重点覆盖近期修复的字段解析逻辑）.

运行: C:\\Espressif\\tools\\python\\v6.0.2\\venv\\Scripts\\python.exe -m unittest
      test_wifi_analyzer -v
"""
import unittest

from wifi_analyzer import (
    format_board_info, format_stream_status, assess_network, _sec_of)


class TestSecurityAssessment(unittest.TestCase):
    """安全评估：加密风险分级与口令隐患推断。"""

    def test_open_network_critical(self):
        level, grade, notes = assess_network("FreeWifi", "OPEN")
        self.assertEqual(level, "critical")
        self.assertEqual(grade, "D")
        self.assertIn("开放网络", notes)

    def test_wpa2_default_grade_a(self):
        level, grade, notes = assess_network("MyHome", "WPA2-PSK")
        self.assertEqual(level, "info")
        self.assertEqual(grade, "A")
        self.assertIn("WPA2", notes)

    def test_default_naming_flag(self):
        # JISU 命中默认口令字典 -> 从 info 降为 low
        level, grade, notes = assess_network("JISU", "WPA2-PSK")
        self.assertEqual(level, "low")
        self.assertIn("JISU", notes)
        self.assertIn("默认口令", notes)

    def test_wep_critical(self):
        level, grade, _ = assess_network("Legacy", "WEP")
        self.assertEqual(level, "critical")

    def test_wpa3_info(self):
        level, grade, _ = assess_network("NewAP", "WPA3-SAE")
        self.assertEqual(level, "info")
        self.assertEqual(grade, "A")

    def test_sec_of_classify(self):
        self.assertEqual(_sec_of("WPA2-PSK")[0], "wpa2")
        self.assertEqual(_sec_of("WPA3-SAE")[0], "wpa3")
        self.assertEqual(_sec_of("")[0], "open")
        self.assertEqual(_sec_of("WEP")[0], "wep")
        self.assertEqual(_sec_of("WPA-PSK")[0], "wpa1")

    def test_hidden_wpa2_low(self):
        level, grade, _ = assess_network("HiddenNet", "WPA2-PSK", is_hidden=1)
        self.assertEqual(level, "low")

    def test_no_risk_notes_fallback(self):
        _, _, notes = assess_network("HomeAP", "WPA2-PSK")
        self.assertIn("WPA2", notes)
        self.assertTrue(notes)


class TestParseAiJson(unittest.TestCase):
    """_parse_ai_json: 模型返回文本 -> 结构化条目数组。"""

    def _parse(self, text):
        # 通过类方法绑定（不实例化 GUI 窗口）
        import wifi_analyzer
        return wifi_analyzer.WifiAnalyzerWindow._parse_ai_json(None, text)

    def test_plain_json(self):
        text = ('[{"bssid":"aa:bb:cc:11:22:33","ssid":"JISU",'
                '"vendor":"Huawei","model":"","device_type":"Router",'
                '"default_password":"admin;admin","confidence":"高",'
                '"basis":"OUI 归属"}]')
        out = self._parse(text)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["vendor"], "Huawei")
        self.assertEqual(out[0]["default_password"], "admin;admin")
        self.assertEqual(out[0]["bssid"], "aa:bb:cc:11:22:33")

    def test_markdown_wrapped(self):
        text = ('```json\n[{"bssid":"aa:bb:cc:11:22:33",'
                '"vendor":"Huawei","basis":"OUI"}]\n```')
        out = self._parse(text)
        self.assertEqual(out[0]["vendor"], "Huawei")

    def test_with_surrounding_text(self):
        text = ('识别结果如下：\n[{"bssid":"aa:bb:cc:11:22:33",'
                '"vendor":"TP-Link"}]\n以上。')
        out = self._parse(text)
        self.assertEqual(out[0]["vendor"], "TP-Link")

    def test_none_fields_become_empty(self):
        text = '[{"bssid":"aa:bb:cc:11:22:33","vendor":null,"model":null}]'
        out = self._parse(text)
        self.assertEqual(out[0]["vendor"], "")
        self.assertEqual(out[0]["model"], "")

    def test_non_array_raises(self):
        with self.assertRaises(ValueError):
            self._parse('{"bssid":"aa:bb:cc:11:22:33"}')


class TestFormatBoardInfo(unittest.TestCase):
    """format_board_info: /api/system-info JSON -> 连接状态标签。"""

    def test_actual_firmware_fields(self):
        """固件实际返回的字段名（修复目标）：应全部正确解析。"""
        info = {
            "idf_version": "v6.0.2",
            "chip_model": 23,
            "chip_cores": 1,
            "mac_address": "44:bd:8d:d0:8c:78",
            "free_heap": 175040,
            "features": "WiFi 802.11bgn, BLE",
        }
        label = format_board_info(info)
        self.assertIn("在线", label)
        self.assertIn("芯片型号 23", label)
        self.assertIn("IDF v6.0.2", label)
        self.assertIn("MAC 44:bd:8d:d0:8c:78", label)
        self.assertIn("剩余堆 175040B", label)

    def test_old_wrong_keys_do_not_break(self):
        """早期使用的错误字段名（chip/idf/firmware）不应崩溃，回退为 ?。"""
        info = {"chip": "ESP32-C5", "idf": "v6.0.2", "firmware": "FinalDance"}
        label = format_board_info(info)
        self.assertIn("芯片型号 ?", label)
        self.assertIn("IDF ?", label)
        self.assertIn("MAC ?", label)
        self.assertIn("剩余堆 0B", label)

    def test_empty_info(self):
        """空 JSON / 缺字段时全部回退，不抛异常。"""
        label = format_board_info({})
        self.assertIn("芯片型号 ?", label)
        self.assertIn("IDF ?", label)
        self.assertIn("MAC ?", label)
        self.assertIn("剩余堆 0B", label)

    def test_missing_some_fields(self):
        """部分字段缺失时逐项回退。"""
        info = {"chip_model": 23, "mac_address": "aa:bb"}
        label = format_board_info(info)
        self.assertIn("芯片型号 23", label)
        self.assertIn("IDF ?", label)
        self.assertIn("MAC aa:bb", label)
        self.assertIn("剩余堆 0B", label)


class TestFormatStreamStatus(unittest.TestCase):
    """format_stream_status: 开关布尔 -> (文本, 颜色)。"""

    def test_enabled(self):
        txt, color = format_stream_status(True)
        self.assertIn("自动扫描", txt)
        self.assertIn("已开启", txt)
        self.assertEqual(color, "#34d399")

    def test_disabled(self):
        txt, color = format_stream_status(False)
        self.assertIn("自动扫描", txt)
        self.assertIn("已关闭", txt)
        self.assertEqual(color, "#8b93a7")

    def test_int_coercion(self):
        """固件返回的 enabled 可能是 0/1，应正确映射。"""
        txt, _ = format_stream_status(1)
        self.assertIn("已开启", txt)
        txt, _ = format_stream_status(0)
        self.assertIn("已关闭", txt)


if __name__ == "__main__":
    unittest.main()
