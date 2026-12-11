const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function load(name, dependencies) {
  const module = { exports: {} };
  const source = fs.readFileSync(path.join(__dirname,
    '../src/controllers/middlewaresControllers/createAuthMiddleware', name + '.js'), 'utf8');
  vm.runInNewContext(source, { module, require(name) {
    if (!Object.hasOwn(dependencies, name)) throw Error('Unexpected dependency: ' + name);
    return dependencies[name];
  }, process: { env: { JWT_SECRET: 'test-only' } } });
  return module.exports;
}
function response() {
  return { code: 200, status(code) { this.code = code; return this; }, json(body) { this.body = body; return this; } };
}
function mongoose(user, password) {
  return { model(name) { return { findOne() {
    const value = name.endsWith('Password') ? password : user;
    return { then(resolve) { resolve(value); }, exec: async () => value };
  } }; } };
}
test('password reset for missing user returns 404 instead of throwing', async () => {
  const reset = load('resetPassword', {
    mongoose: mongoose(null, null), jsonwebtoken: {}, bcryptjs: {}, joi: {}, shortid: {}
  });
  const res = response();
  await reset({body: {userId: 'missing', password: 'test-password', resetToken: 'test'}}, res, {userModel: 'Admin'});
  assert.equal(res.code, 404);
});
for (const [name, user, password, verify, expected] of [
  ['disabled user', {enabled: false}, {loggedSessions: ['token']}, () => ({id: 'u'}), 401],
  ['missing password record', {enabled: true}, null, () => ({id: 'u'}), 401],
  ['invalid JWT', {enabled: true}, {loggedSessions: ['token']}, () => { throw Object.assign(new Error('malformed token'), {name: 'JsonWebTokenError'}); }, 401],
  ['valid session', {enabled: true}, {loggedSessions: ['token']}, () => ({id: 'u'}), 200],
]) {
  test(name, async () => {
    const auth = load('isValidAuthToken', {mongoose: mongoose(user, password), jsonwebtoken: {verify}});
    const req = {headers: {authorization: 'Bearer token'}};
    const res = response();
    let authorized = false;
    await auth(req, res, () => { authorized = true; }, {userModel: 'Admin'});
    assert.equal(res.code, expected);
    assert.equal(authorized, expected === 200);
  });
}
