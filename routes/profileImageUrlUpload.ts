/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import net from 'node:net'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isSafeUrl (urlStr: string): boolean {
  try {
    const parsedUrl = new URL(urlStr)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    const hostname = parsedUrl.hostname.toLowerCase()

    // 1. Block localhost and its subdomains, and single-label hosts
    if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === 'localhost.') {
      return false
    }

    if (!hostname.includes('.')) {
      return false
    }

    // 2. Check if host is IPv4
    if (net.isIPv4(hostname)) {
      if (isPrivateIPv4(hostname)) {
        return false
      }
    }
    // 3. Check if host is IPv6
    else if (net.isIPv6(hostname)) {
      if (isPrivateIPv6(hostname)) {
        return false
      }
    }
    // 4. If hostname is a domain, check for any alternative IP representation or suspicious characters
    else {
      const domainRegex = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$/i
      if (!domainRegex.test(hostname)) {
        return false
      }

      if (hostname.startsWith('0x')) {
        return false
      }
      if (/^[0-9.]+$/.test(hostname)) {
        const parts = hostname.split('.')
        if (parts.every(part => /^\d+$/.test(part))) {
          return false
        }
      }
    }

    return true
  } catch {
    return false
  }
}

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(isNaN)) {
    return true
  }
  const [o1, o2, o3, o4] = parts

  // Loopback: 127.0.0.0/8
  if (o1 === 127) return true

  // Private Class A: 10.0.0.0/8
  if (o1 === 10) return true

  // Private Class B: 172.16.0.0/12 (172.16.x.x to 172.31.x.x)
  if (o1 === 172 && o2 >= 16 && o2 <= 31) return true

  // Private Class C: 192.168.0.0/16
  if (o1 === 192 && o2 === 168) return true

  // Link-local: 169.254.0.0/16
  if (o1 === 169 && o2 === 254) return true

  // Unspecified: 0.0.0.0/32
  if (o1 === 0) return true

  // Multicast: 224.0.0.0/4
  if (o1 >= 224 && o1 <= 239) return true

  // Broadcast: 255.255.255.255/32
  if (o1 === 255 && o2 === 255 && o3 === 255 && o4 === 255) return true

  return false
}

function isPrivateIPv6 (ip: string): boolean {
  const cleanIp = ip.toLowerCase().trim()

  // Loopback
  if (cleanIp === '::1' || cleanIp === '0:0:0:0:0:0:0:1' || cleanIp === '[::1]') return true

  // Unspecified
  if (cleanIp === '::' || cleanIp === '0:0:0:0:0:0:0:0') return true

  // Unique Local Addresses (ULA): fc00::/7
  if (cleanIp.startsWith('fc') || cleanIp.startsWith('fd')) return true

  // Link-local: fe80::/10
  if (/^fe[89ab]/i.test(cleanIp)) return true

  // IPv4-mapped IPv6
  const ipv4MappedMatch = cleanIp.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)
  if (ipv4MappedMatch) {
    return isPrivateIPv4(ipv4MappedMatch[1])
  }

  return false
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (typeof url === 'string') {
        if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
        const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
        if (loggedInUser) {
          if (!isSafeUrl(url)) {
            res.location(process.env.BASE_PATH + '/profile')
            res.redirect(process.env.BASE_PATH + '/profile')
            return
          }
          try {
            const response = await fetch(url)
            if (!response.ok || !response.body) {
              throw new Error('url returned a non-OK status code or an empty body')
            }
            const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
            const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
            await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
          } catch (error) {
            try {
              const user = await UserModel.findByPk(loggedInUser.data.id)
              await user?.update({ profileImage: url })
              logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
            } catch (error) {
              next(error)
              return
            }
          }
        } else {
          next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
          return
        }
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
