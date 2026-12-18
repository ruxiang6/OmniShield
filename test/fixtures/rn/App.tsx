import React, { useEffect, useState } from 'react';
import { Text, View } from 'react-native';

const BankRN = {
  SECRET: 'RN-SECRET-KEY-2026',
  sign(order: string, amount: number): string {
    const s = this.SECRET + '|' + order + '|' + amount;
    let h = 2166136261;
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return ('00000000' + h.toString(16)).slice(-8);
  },
};

export default function App() {
  const [r, setR] = useState('');
  useEffect(() => {
    const v = 'sig=' + BankRN.sign('ORD-7', 8800) + ' n=' + [1, 2, 3, 4].reduce((a, b) => a + b, 0);
    setR(v);
    console.log('BANKRN RESULT ' + v);
    // iOS Release 下 RCTLog 只记录 error 级别：再用 console.error 打一份，测试从系统日志取
    console.error('BANKRN RESULT ' + v);
  }, []);
  return (
    <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center' }}>
      <Text>{r}</Text>
    </View>
  );
}
