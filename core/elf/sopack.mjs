// 开源版占位：SO 加壳 / SO 虚拟化为商业版能力。packSo 返回「跳过」，调用方按「未加壳」如实报告
import { CommercialOnly, COMMERCIAL_MSG } from '../edition.mjs'
export function buildStub() { throw new CommercialOnly('SO 加壳') }
export function parse() { throw new CommercialOnly('SO 加壳') }
export function packSo() { return { skip: `SO 加壳 / 虚拟化：${COMMERCIAL_MSG}` } }
export function unpackForVerify() { throw new CommercialOnly('SO 加壳') }
export function chachaBlock() { throw new CommercialOnly('SO 加壳') }
