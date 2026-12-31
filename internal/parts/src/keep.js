// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Runs one JavaScript file after another in the same Node.js, so that variables stay. It is started by box
// inside a session: file 3 says what to run next, and file 4 takes the exit code.
'use strict'
{
  const fs = require('fs'), net = require('net'), path = require('path'), util = require('util')
  const v8 = require('v8'), vm = require('vm'), inspector = require('inspector'), { createRequire, isBuiltin } = require('module'), { pathToFileURL } = require('url')
  const session = new inspector.Session()
  session.connect()
  const orders = new net.Socket({ fd: 3, readable: true, writable: false })
  const stopped = Symbol('stopped')
  let running = false, waiting = [], text = ''

  const finish = code => {
    if (!running) return
    running = false
    fs.writeSync(4, code + '\n')
    orders.ref()
    next()
  }
  const next = () => {
    if (running || waiting.length === 0) return
    running = true
    orders.unref()
    run(waiting.shift())
  }
  orders.on('data', b => {
    text += b
    for (let i; (i = text.indexOf('\n')) >= 0; text = text.slice(i + 1)) waiting.push(JSON.parse(text.slice(0, i)))
    next()
  })

  // Scripts cannot hold import statements, so those become calls. Node.js itself says where they are, which
  // leaves text that only looks like one alone.
  let here = process.cwd() + '/'
  const load = name => /^\.{0,2}\//.test(name) ? import(pathToFileURL(path.resolve(here, name)).href)
    : isBuiltin(name) || /^[a-z]+:/.test(name) ? import(name)
    : import(pathToFileURL(createRequire(here).resolve(name)).href)
  Object.defineProperty(globalThis, Symbol.for('box.import'), { value: load })
  const call = `globalThis[Symbol.for('box.import')]`
  const names = s => s.replace(/([\w$]+)\s+as\s+([\w$]+)/g, '$1: $2')
  const statement = /import\s*(?:([\w$]+)\s*,?\s*)?(?:\*\s*as\s+([\w$]+)|(\{[^}]*\}))?\s*(?:from)?\s*(['"][^'"\n]+['"])(?:\s*with\s*\{[^}]*\})?[ \t]*;?/y
  const check = code => {
    try {
      new vm.Script('(async () => {\n' + code + '\n})', { filename: 'box', lineOffset: -1 })
    } catch (e) {
      return e.stack
    }
  }
  const script = (code, file) => {
    for (let turn = 0; turn < 1000; turn++) {
      const [, line, column] = /^box:(\d+)\n.*\n( *)\^/.exec(check(code.replace(/\bimport\.meta\b/g, 'import_meta'))) ?? []
      if (!line) break
      const at = code.split('\n').slice(0, line - 1).reduce((n, l) => n + l.length + 1, 0) + column.length
      let found, to
      if (code.startsWith('export', at)) [found, to] = [/^export\s*(?:default\s*(?=(?:async\s+)?(?:function|class)\s*[\w$])|default\s|\{[^}]*\};?)?/.exec(code.slice(at))[0], '']
      else {
        statement.lastIndex = at
        const m = statement.exec(code)
        if (!m) break
        const get = `await ${call}(${m[4]});`
        found = m[0]
        to = [m[1] && `const { default: ${m[1]} } = ${get}`, m[2] && `const ${m[2]} = ${get}`, m[3] && `const ${names(m[3])} = ${get}`].filter(Boolean).join(' ') || get
        to += '\n'.repeat(found.split('\n').length - 1) // later lines keep their numbers
      }
      code = code.slice(0, at) + to + code.slice(at + found.length)
    }
    // The same for import.meta and import(). Whether one is code shows when an impossible character takes its place.
    const meta = `(${JSON.stringify({ url: pathToFileURL(file).href, filename: file, dirname: path.dirname(file) })})`
    const plain = code.replace(/\bimport\.meta\b/g, 'import_meta')
    if (check(plain)) return code
    const done = []
    let rest = 0
    for (const m of plain.matchAll(/\bimport(_meta\b|\s*(?=\())/g)) {
      if (code[m.index + 6] === '_' || !check(plain.slice(0, m.index) + '#' + plain.slice(m.index + 1))) continue
      done.push(code.slice(rest, m.index), m[1] === '_meta' ? meta : call)
      rest = m.index + m[0].length
    }
    return done.join('') + code.slice(rest)
  }

  const show = (e, where = '') => console.error(util.types.isNativeError(e) ? where + tidy(util.inspect(e)) : 'Uncaught ' + util.inspect(e))

  // What ends early, for example with process.exit, leaves no timers behind that later files would wait for.
  const timers = new Set()
  for (const [set, clear] of [['setTimeout', 'clearTimeout'], ['setInterval', 'clearInterval'], ['setImmediate', 'clearImmediate']]) {
    const original = globalThis[set]
    const wrapped = (f, ...more) => {
      if (typeof f !== 'function') return original(f, ...more)
      const t = original(function (...a) {
        if (set !== 'setInterval') timers.delete(drop)
        return f.apply(this, a)
      }, ...more)
      const drop = () => globalThis[clear](t)
      timers.add(drop)
      return t
    }
    Object.defineProperty(wrapped, 'name', { value: set })
    if (original[util.promisify.custom]) wrapped[util.promisify.custom] = original[util.promisify.custom]
    globalThis[set] = wrapped
  }
  const abandon = code => {
    if (!running) return
    for (const drop of timers) drop()
    timers.clear()
    for (const h of process._getActiveHandles?.() ?? []) if (h !== orders && h !== process.stdout && h !== process.stderr) h.unref?.()
    finish(code)
  }
  const tidy = text => String(text).split(/\n    at (?:Session\.post|\w+ \(\/\.box)/)[0]

  let settled = true
  let turn = 0
  const run = o => {
    const mine = ++turn
    for (const e of o.env || []) process.env[e.slice(0, e.indexOf('='))] = e.slice(e.indexOf('=') + 1)
    process.exitCode = undefined
    const file = path.resolve(o.file)
    process.argv = [process.argv[0], file, ...(o.args || [])]
    let input, code
    Object.defineProperty(process, 'stdin', { configurable: true, get: () => input ??= fs.createReadStream(null, { fd: 0, autoClose: false }) })
    try {
      code = fs.readFileSync(file, 'utf8').replace(/^#!.*/, '')
    } catch (e) {
      console.error(String(e))
      return finish(1)
    }
    here = path.dirname(file) + '/'
    globalThis.require = createRequire(file)
    globalThis.__filename = file
    globalThis.__dirname = path.dirname(file)
    globalThis.module = { exports: {}, filename: file }
    globalThis.exports = globalThis.module.exports
    settled = false
    const failed = e => {
      if (mine !== turn || !running) return
      settled = true
      if (Object(e) == stopped || e?.valueOf?.() === stopped) return
      const where = e instanceof SyntaxError && check(code)?.split('\n\n')[0].replace(/^box/, o.file)
      show(e, where ? where + '\n' : '')
      process.exitCode ||= 1
    }
    code = script(code, file)
    // The inspector is what lets a later file declare the same names again, and wait at its top level. It
    // breaks if the promise it waits for is ever collected, so that one is kept.
    let promise
    const stop = v8.promiseHooks.onInit(p => { promise ??= p })
    session.post('Runtime.evaluate', { expression: code + `\n//# sourceURL=${o.file}`, replMode: true, awaitPromise: true }, (err, r) => {
      pending.delete(promise)
      const bad = r?.exceptionDetails, e = bad?.exception
      if (!err && !bad) {
        if (mine === turn) settled = true
      } else if (e?.objectId) {
        report = failed
        session.post('Runtime.callFunctionOn', { objectId: e.objectId, functionDeclaration: `function () { globalThis[Symbol.for('box.report')](this) }` })
        session.post('Runtime.releaseObject', { objectId: e.objectId })
      } else failed(err ?? e?.value)
    })
    stop()
    if (!settled) pending.add(promise)
  }
  const pending = new Set()
  let report
  Object.defineProperty(globalThis, Symbol.for('box.report'), { value: e => report(e) })

  // The file is done once nothing is left to wait for, as with Node.js itself.
  process.on('beforeExit', () => {
    if (!running) return
    if (!settled) console.error('Warning: the code waits for something that never comes')
    finish((process.exitCode ?? (settled ? 0 : 13)) & 255)
  })
  process.on('uncaughtException', e => {
    if (e === stopped) return
    show(e)
    abandon(1)
  })
  process.exit = process.reallyExit = code => {
    abandon((code ?? process.exitCode ?? 0) & 255)
    throw stopped
  }
  process.on('SIGINT', () => {
    if (running) console.error('Interrupted')
    abandon(130)
  })
}
