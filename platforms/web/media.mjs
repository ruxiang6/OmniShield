// 开源版占位：H5 媒体资源加密为商业版能力：不改动文件，报告里说明
import { COMMERCIAL_MSG } from '../../core/edition.mjs'
export const MEDIA_EXT = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg', 'mp3', 'ogg', 'wav', 'm4a', 'aac', 'mp4', 'webm']
export function encryptMedia() { return { files: 0, bytes: 0, skipped: [], pages: 0, commercial: `H5 媒体资源加密：${COMMERCIAL_MSG}` } }
