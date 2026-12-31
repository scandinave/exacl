import assert = require('assert');
import {expect} from 'chai';
import Authorizer = require('../src/index');

const permission = 'private:video:view';
const permissionsParent = 'private:users';
const permissionWildcard = 'private:users:*';
const permissionOne = 'private:users:1';
const permissions = ['private:users:add', 'private:users:*', 'private:applications:*:logs', 'private:users:list',
  'private:users:?', 'private:users:+'];
const principal = {
  id: '1',
  name: 'Principal',
  permissions
};
const response: Authorizer.Response = {
  status: () => ({send() {}})
};

describe('Flatten array', () => {
  it('sould return array when passed single string', () => {
    const flattenArray = Authorizer.flattenPermissions(permission);
    expect(flattenArray).to.be.an('array');
    expect(flattenArray).to.have.length(1);
  });

  it('sould return array when passed array', () => {
    const flattenArray = Authorizer.flattenPermissions(permissions);
    expect(flattenArray).to.be.an('array');
    expect(flattenArray).to.have.length(permissions.length);
  });

  it('sould return array when passed an array of string and array', () => {
    const flattenArray = Authorizer.flattenPermissions([permission, permissions]);
    expect(flattenArray).to.be.an('array');
    expect(flattenArray).to.have.length(permissions.length + 1);
  });
});

describe('Permissions compilation', () => {
  it('sould return the compile form of one permission', () => {
    expect(Authorizer.compilePermissions(permission)).to.be.equals('^((private:video:view))$');
  });

  it('sould return the compile form of a wildcard permission', () => {
    const compilePermission = Authorizer.compilePermissions(permissionWildcard);
    expect(compilePermission).to.be.equals('^((private:users:[a-zA-Z0-9\-_:\*\]*))$');
  });

  it('sould return the compile form of an array of permissions', () => {
    const arrayCompiled = Authorizer.compilePermissions(permissions);
    expect(arrayCompiled).to.be.equals('^((private:users:add)|(private:users:[a-zA-Z0-9\-_:\*]*)|(private:applications:[a-zA-Z0-9\-_:\*]*:logs)|(private:users:list)|(private:users:[a-zA-Z0-9\-_:\?]?)|(private:users:[a-zA-Z0-9\-_:\+]+))$');
  });
});

describe('Principal check', () => {
  it('should return a principal object with permission when principal passed as request object', () => {
    const req = {
      headers: {},
      user: principal
    };
    try {
      Authorizer.withPrincipal(req, response);
      assert(true);
    } catch (err) {
      assert(false);
    }
  });

  it('should return a principal object with permission when principal passed as request session object', () => {
    const req = {
      headers: {},
      session: {
        user: principal
      }
    };
    try {
      Authorizer.withPrincipal(req, response);
      assert(true);
    } catch (err) {
      assert(false);
    }
  });

  it('should return failed when not principal is not present ether in request or session', () => {
    try {
      Authorizer.withPrincipal({headers: {}, ...principal}, response);
      assert(false);
    } catch (err) {
      assert(true);
    }
  });

  it('should failed when principal is undefined', () => {
    try {
      Authorizer.withPrincipal({headers: {}}, response);
      assert(false);
    } catch (err) {
      assert(true);
    }
  });

  it('should failed when principal permission is undefined', () => {
    try {
      Authorizer.withPrincipal({
        headers: {},
        user: {}
      }, response);
      assert(false);
    } catch (err) {
      assert(true);
    }
  });

  describe('Principal permissions check', () => {
    it('should return that the principal has correct permissions', () => {
      expect(Authorizer.checkPermissions(principal, [permissions])).to.be.equal(true);
    });

    it('should return that the principal has correct permissions private:users:*', () => {
      expect(Authorizer.checkPermissions(principal, [permissionWildcard])).to.be.equal(true);
    });

    it('should return that the principal has correct permissions private:users:1', () => {
      expect(Authorizer.checkPermissions(principal, [permissionOne])).to.be.equal(true);
    });


    it('should return that the principal has no permissions', () => {
      expect(Authorizer.checkPermissions(principal, permission)).to.be.equal(false);
      expect(Authorizer.checkPermissions(principal, [permissionsParent])).to.be.equal(false);
    });

    it('should match regex special characters literally', () => {
      ['a.b:view', 'a(b|c):view', 'a[bc]:view', 'a\\d:view', '^a$:view', 'a{2}:view'].forEach(special => {
        expect(Authorizer.checkPermissions({permissions: [special]}, special)).to.be.equal(true);
        expect(Authorizer.checkPermissions({permissions: ['other', special]}, special)).to.be.equal(true);
      });
      expect(Authorizer.checkPermissions({permissions: ['a.b:view']}, 'aXb:view')).to.be.equal(false);
      expect(Authorizer.checkPermissions({permissions: ['other', 'a.b:view']}, 'aXb:view')).to.be.equal(false);
      expect(Authorizer.checkPermissions({permissions: ['a.b:*']}, 'a.b:view')).to.be.equal(true);
    });
  });
});

describe('isPermitted middleware', () => {
  const defaultWithPrincipal = Authorizer.withPrincipal;

  afterEach(() => {
    Authorizer.withPrincipal = defaultWithPrincipal;
  });

  /**
   * Run the middleware and record the calls made to next and to the response.
   * @param req The request properties
   * @param required The required permission
   * @return The arguments of each next call, and the response status
   */
  async function run(req: Partial<Authorizer.Request>, required: string) {
    const result: {nextCalls: any[][], status: number | null} = {nextCalls: [], status: null};
    const res: Authorizer.Response = {
      status(code) {
        result.status = code;

        return {send() {}};
      }
    };
    await Authorizer.isPermitted(required)({headers: {}, ...req}, res, (...args) => result.nextCalls.push(args));

    return result;
  }

  it('should call next when the default principal has the permission', async () => {
    expect(await run({user: principal}, permissionOne)).to.deep.equal({nextCalls: [[]], status: null});
  });

  it('should respond 403 without calling next when the permission is missing', async () => {
    expect(await run({user: principal}, permission)).to.deep.equal({nextCalls: [], status: 403});
  });

  it('should support an asynchronous withPrincipal', async () => {
    Authorizer.withPrincipal = async () => principal;
    expect(await run({}, permissionOne)).to.deep.equal({nextCalls: [[]], status: null});
  });

  it('should pass a synchronous withPrincipal error to next once', async () => {
    const {nextCalls, status} = await run({}, permissionOne);
    expect(nextCalls).to.have.length(1);
    expect(nextCalls[0][0]).to.be.an('error');
    expect(status).to.be.equal(null);
  });

  it('should pass the original asynchronous withPrincipal error to next once', async () => {
    const error = new Error('db down');
    Authorizer.withPrincipal = async () => {
      throw error;
    };
    const {nextCalls, status} = await run({}, permissionOne);
    expect(nextCalls).to.have.length(1);
    expect(nextCalls[0][0]).to.be.equal(error);
    expect(status).to.be.equal(null);
  });
});
