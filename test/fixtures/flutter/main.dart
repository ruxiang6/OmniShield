import 'package:flutter/material.dart';

class BankFl {
  static const secret = 'FLUTTER-SECRET-2026';
  static String sign(String order, int amount) {
    final s = '$secret|$order|$amount';
    var h = 2166136261;
    for (final c in s.codeUnits) {
      h ^= c;
      h = (h * 16777619) & 0xffffffff;
    }
    return h.toRadixString(16).padLeft(8, '0');
  }
}

void main() {
  final r = 'sig=${BankFl.sign('ORD-7', 8800)} n=${[1, 2, 3, 4].reduce((a, b) => a + b)}';
  debugPrint('BANKFL RESULT $r');
  print('BANKFL RESULT $r');
  runApp(MaterialApp(home: Scaffold(body: Center(child: Text(r)))));
}
