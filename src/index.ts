/**
 * MIT License

Copyright (c) [year] [fullname]

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
 */

/**
 * Base class to handle ACL permission
 */
class Authorizer {


  /**
   * Check that the Princical has the correct permission.
   * @param permissions The permissions to check against Principal permissions
   * @return The middelware function.
   */
  static isPermitted(...permissions: Authorizer.PermissionList): Authorizer.Middleware {
    return async (req, res, next) => {
      try {
        const principal = await Authorizer.withPrincipal(req, res);
        if (!Authorizer.checkPermissions(principal, Authorizer.flattenPermissions(permissions))) {
          Authorizer.onDenied(res);

          return;
        }
      } catch (err) {
        next(err);

        return;
      }
      // Outside of the try block, so that an error thrown by next() never triggers a second call.
      next();
    };
  }

  /**
   * Check that the Princical has the correct permission. This is the equivalent of isPermitted middleware but in a method that can be use anyware.
   * @param req The request
   * @param res the response
   * @param permissions The permissions to check against Principal permissions
   * @return True if the principal has the permission. false otherwise.
   */
  static async checkIsPermitted(req: Authorizer.Request, res: Authorizer.Response, ...permissions: Authorizer.PermissionList): Promise<boolean> {
    try {
      const principal = await Authorizer.withPrincipal(req, res);
      if (Authorizer.checkPermissions(principal, Authorizer.flattenPermissions(permissions))) {
        return true;
      }
      return false;
    } catch (err) {
      throw new Error(err as string);
    }
  }

  /**
   * Check that the Princical has the correct permission.
   * @param principal The principal against which validate permissions
   * @param permissions The permissions to check against Principal permissions
   * @return true if the principal has correct permission. False otherwise.
   */
  static checkPermissions(principal: Authorizer.Principal, permissions: string | Authorizer.PermissionList): boolean {
    if (principal.permissions.length !== 0) {

      const principalPermissions = Authorizer.compilePermissions(principal.permissions);
      const required = Authorizer.flattenPermissions(permissions);
      let found = false;
      let i = 0;
      while (found === false && required.length !== 0 && i < required.length) {
        found = new RegExp(principalPermissions).test(required[i]);
        i++;
      }

      return found;
    }

    return false;
  }
  /**
   * Return the principal object.
   * @param req the request object.
   * @param res the request response object.
   * @return The principal object
   */
  static withPrincipal(req: Authorizer.Request, res: Authorizer.Response): Authorizer.Principal | Promise<Authorizer.Principal> {
    const principal = req.user || (req.session ? req.session.user || null : null);
    if (principal === null) {
      throw new Error(`No principal found.
      You must pass a user object in the request, in the request.session or
      defined the withPrincipal function of the authorizer`);
    } else if (!principal.permissions) {
      throw new Error(`Principal object found. but it does do contains a 'permissions' property`);
    } else {
      return principal;
    }
  }

  /**
   * Invoke when something went wrong during the authorization process.
   * Can be override to defined custom error handling.
   * @param res The request response object.
   */
  static onDenied(res: Authorizer.Response): void {
    res.status(403).send({error: 'You are not allowed to access this resources'});
  }

  /**
   * Compile a single permission as a regex source.
   * Only the *, ? and + wildcards are interpreted, any other special character is matched literally.
   * @param permission The permission to compile.
   * @return The regex source.
   */
  static compilePermission(permission: string): string {
    return permission.replace(/[.\\^$|(){}[\]]/g, '\\$&')
      .replace(/\*/g, '[a-zA-Z0-9-_:*]*')
      .replace(/\?/g, '[a-zA-Z0-9-_:?]?')
      .replace(/\+/g, '[a-zA-Z0-9-_:+]+');
  }

  /**
   * Compile permissions string as regex.
   * @param permissions Principal permissions.
   * @return The regex source matching any of the permissions.
   */
  static compilePermissions(permissions: string | Authorizer.PermissionList): string {
    const compiled = Authorizer.flattenPermissions(permissions)
      .map(Authorizer.compilePermission)
      .join(')|(');

    return `^((${compiled}))$`;
  }

  /**
   * Merge string and array into a single array.
   * @param permissions A list of permission string or array of permission string
   * @return The flatten array that contains all the permission.
   */
  static flattenPermissions(permissions: string | Authorizer.PermissionList): string[] {
    let flatPermissions: string[] = [];
    if (!Array.isArray(permissions)) {
      flatPermissions.push(permissions);
    } else {
      permissions.forEach(permission => {
        if (Array.isArray(permission)) {
          flatPermissions = flatPermissions.concat(permission);
        } else {
          flatPermissions.push(permission);
        }
      });
    }

    return flatPermissions;
  }
}

// Types only: this namespace does not generate any code.
namespace Authorizer {
  /** Permissions, optionally grouped in arrays. */
  export type PermissionList = Array<string | string[]>;

  /** The entity, usually a user, that holds permissions. */
  export interface Principal {
    permissions: string | string[];
  }

  /** The part of the Express request used by the authorizer. */
  export interface Request {
    headers: object;
    user?: any;
    session?: any;
  }

  /** The part of the Express response used by the authorizer. */
  export interface Response {
    status(code: number): {send(body: any): any};
  }

  export type Next = (err?: any) => void;

  export type Middleware = (req: Request, res: Response, next: Next) => Promise<void>;
}

export = Authorizer;
