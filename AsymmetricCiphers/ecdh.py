"""Elliptic Curve Diffie-Hellman (ECDH) Key Exchange with Step-by-Step Solution"""

import random
from dataclasses import dataclass
from utils.formatting_utils import print_section_header, clear_screen


@dataclass
class Point:
    """A point on an elliptic curve"""

    x: int
    y: int

    def __eq__(self, other: object) -> bool:
        """Check equality of two points"""
        if isinstance(other, Point):
            return self.x == other.x and self.y == other.y
        return False

    def __hash__(self) -> int:
        """Hash function for Point to allow usage in sets/dicts"""
        return hash((self.x, self.y))


# Special point representing the point at infinity (identity element)
INFINITY = None


class EllipticCurve:
    """Elliptic Curve over a finite field of the form y^2 ≡ x^3 + ax + b (mod p)"""

    def __init__(self, a: int, b: int, p: int, order: int | None = None) -> None:
        """Initialize an elliptic curve of the form y^2 ≡ x^3 + ax + b (mod p)

        Raises:
            ValueError: If the curve parameters are invalid
        """
        self.a = a
        self.b = b
        self.p = p
        self.order = order  # Number of points on the curve, if known

        # Verify that 4a^3 + 27b^2 ≠ 0 (mod p)
        discriminant = (4 * (a**3) + 27 * (b**2)) % p
        if discriminant == 0:
            msg = "Invalid curve parameters: discriminant is zero"
            raise ValueError(msg)

    def is_on_curve(self, point: Point | None) -> bool:
        """Check if a point lies on the curve"""
        if point is None:  # Point at infinity
            return True

        x, y = point.x, point.y
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add_points(
        self,
        point1: Point | None,
        point2: Point | None,
        show_steps: bool = False,
    ) -> Point | None:
        """Add two points on the curve with optional step-by-step calculations

        Raises:
            ValueError: If points are not on the curve
        """
        # Handle special cases involving point at infinity
        if point1 is None:
            return point2
        if point2 is None:
            return point1

        # Ensure points are on curve
        if not (self.is_on_curve(point1) and self.is_on_curve(point2)):
            msg = "Points must be on the curve"
            raise ValueError(msg)

        x1, y1 = point1.x, point1.y
        x2, y2 = point2.x, point2.y

        # point1 + (-point1) = O
        if x1 == x2 and (y1 + y2) % self.p == 0:
            if show_steps:
                print(f"\nPoint addition: ({x1},{y1}) + ({x2},{y2})")
                print("Points are additive inverses, result is point at infinity O")
            return None

        if show_steps:
            if point1 == point2:
                print(f"\nPoint doubling: ({x1},{y1}) + ({x1},{y1})")
            else:
                print(f"\nPoint addition: ({x1},{y1}) + ({x2},{y2})")

        # Calculate slope
        if point1 == point2:  # Point doubling
            if y1 == 0:  # Tangent is vertical
                if show_steps:
                    print("Vertical tangent case, result is point at infinity O")
                return None
            # λ = (3x₁² + a) / 2y₁
            numerator = (3 * x1 * x1 + self.a) % self.p
            denominator = (2 * y1) % self.p
            denominator_inv = pow(denominator, -1, self.p)
            slope = (numerator * denominator_inv) % self.p

            if show_steps:
                print("Computing slope λ = (3x₁² + a)/(2y₁) mod p:")
                print(f"  λ = (3({x1})² + {self.a})/(2({y1})) mod {self.p}")
                print(f"  λ = ({numerator})/({denominator}) mod {self.p}")
                print(f"  λ = {numerator} * {denominator}⁻¹ mod {self.p} = {slope}")
        else:  # Point addition
            # λ = (y₂ - y₁) / (x₂ - x₁)
            numerator = (y2 - y1) % self.p
            denominator = (x2 - x1) % self.p
            denominator_inv = pow(denominator, -1, self.p)
            slope = (numerator * denominator_inv) % self.p

            if show_steps:
                print("Computing slope λ = (y₂ - y₁)/(x₂ - x₁) mod p:")
                print(f"  λ = ({y2} - {y1})/({x2} - {x1}) mod {self.p}")
                print(f"  λ = ({numerator})/({denominator}) mod {self.p}")
                print(f"  λ = {numerator} * {denominator}⁻¹ mod {self.p} = {slope}")

        # Calculate new point
        x3 = (slope * slope - x1 - x2) % self.p
        y3 = (slope * (x1 - x3) - y1) % self.p

        if show_steps:
            print("Computing x₃ = λ² - x₁ - x₂ mod p:")
            print(f"  x₃ = {slope}² - {x1} - {x2} mod {self.p} = {x3}")
            print("Computing y₃ = λ(x₁ - x₃) - y₁ mod p:")
            print(f"  y₃ = {slope}({x1} - {x3}) - {y1} mod {self.p} = {y3}")
            print(f"Result: ({x3},{y3})\n")

        return Point(x3, y3)

    def multiply_point(self, k: int, point: Point, show_steps: bool = False) -> Point | None:
        """Multiply a point by an integer k using double-and-add algorithm"""
        if k == 0:
            return None
        if k < 0:
            k = -k
            point = Point(point.x, (-point.y) % self.p)

        if show_steps:
            print(f"\nCalculating {k}P where P = ({point.x}, {point.y}):")
            print(f"Binary representation of {k} = {k:b} (reading from right to left)")
            print("Using double-and-add algorithm:")

        result = None
        addend = point
        step = 1

        while k:
            if k & 1:
                old_result = result
                result = self.add_points(result, addend, show_steps)
                if show_steps and result:
                    if old_result:
                        print(f"Step {step}: Add previous result to {k}P")
                    else:
                        print(f"Step {step}: Start with {addend}")

            addend = self.add_points(addend, addend, show_steps)
            if show_steps and k >> 1:  # Only show doubling if we'll use it
                print(f"Step {step}: Double the point")

            k >>= 1
            step += 1

        if show_steps:
            print(f"Final result: {result}\n")
        return result


class ECDH:
    """Elliptic Curve Diffie-Hellman Key Exchange"""

    def __init__(self, curve: EllipticCurve, generator: Point) -> None:
        """Initialize ECDH with a curve and generator point

        Raises:
            ValueError: If the generator point is not on the curve
        """
        self.curve = curve
        self.generator = generator

        # Verify generator is on curve
        if not curve.is_on_curve(generator):
            msg = "Generator point must be on the curve"
            raise ValueError(msg)

    def generate_private_key(self) -> int:
        """Generate a random private key"""
        if self.curve.order:
            return random.randrange(2, self.curve.order)
        return random.randrange(2, self.curve.p)

    def generate_public_key(self, private_key: int) -> Point:
        """Generate public key from private key

        Raises:
            ValueError: If the private key or generator point is invalid
        """
        public_key = self.curve.multiply_point(private_key, self.generator)
        if public_key is None:
            msg = "Invalid private key or generator point"
            raise ValueError(msg)
        return public_key

    def compute_shared_secret(self, private_key: int, other_public: Point) -> Point:
        """Compute the shared secret

        Raises:
            ValueError: If the other party's public key is invalid
        """
        if not self.curve.is_on_curve(other_public):
            msg = "Invalid public key: point not on curve"
            raise ValueError(msg)
        shared_secret = self.curve.multiply_point(private_key, other_public)
        if shared_secret is None:
            msg = "Failed to compute shared secret"
            raise ValueError(msg)
        return shared_secret


def test_curve_properties(curve: EllipticCurve, base_point: Point) -> None:
    """Test various properties of the elliptic curve implementation"""
    # Test point doubling associativity (2P + P = P + 2P)
    two_p = curve.multiply_point(2, base_point)
    assert curve.add_points(two_p, base_point) == curve.add_points(base_point, two_p), (
        "Point doubling associativity failed"
    )

    # Test point addition is associative: (P + Q) + R = P + (Q + R)
    point_q = curve.multiply_point(4, base_point)  # Using 4P as Q
    point_r = curve.multiply_point(5, base_point)  # Using 5P as R
    left_side = curve.add_points(curve.add_points(base_point, point_q), point_r)
    right_side = curve.add_points(base_point, curve.add_points(point_q, point_r))
    assert left_side == right_side, "Point addition associativity failed"

    # Test that P + (-P) = O (identity element)
    neg_p = Point(base_point.x, (-base_point.y) % curve.p)
    assert curve.add_points(base_point, neg_p) is None, "Point negation failed"

    # Test commutativity: P + Q = Q + P
    assert curve.add_points(base_point, point_q) == curve.add_points(point_q, base_point), (
        "Point addition commutativity failed"
    )

    # Verify order of the generator point if curve order is known
    if curve.order:
        assert curve.multiply_point(curve.order, base_point) is None, "Generator point order verification failed"


def handle_ecdh() -> None:
    """Demonstrate ECDH key exchange with step-by-step solution"""
    print_section_header("ECDH Key Exchange")
    print("This demo uses the curve: y² ≡ x³ + 2x + 2 mod 17")
    print("Base point P = (5, 1)")
    print("Order of the curve = 19")

    # Initialize curve with parameters
    curve = EllipticCurve(a=2, b=2, p=17, order=19)
    generator = Point(5, 1)

    # Test curve properties
    try:
        test_curve_properties(curve, generator)
        print("\n[Self-Test] Curve properties verified successfully.")
    except AssertionError as e:
        print(f"\n[Self-Test] Warning: {e}")

    # Initialize ECDH
    ecdh = ECDH(curve, generator)

    print("\n--- Alice's Parameters ---")
    try:
        alice_private_input = input("Enter Alice's private key (integer < 19) [default=6]: ").strip()
        alice_private = int(alice_private_input) if alice_private_input else 6
    except ValueError:
        print("Invalid input, using default 6")
        alice_private = 6
    
    print(f"Private key a = {alice_private}")
    alice_public = ecdh.generate_public_key(alice_private)
    print(f"Public key A = aP = {alice_private}P = ({alice_public.x}, {alice_public.y})")

    print("\n--- Bob's Parameters ---")
    try:
        bob_private_input = input("Enter Bob's private key (integer < 19) [default=13]: ").strip()
        bob_private = int(bob_private_input) if bob_private_input else 13
    except ValueError:
        print("Invalid input, using default 13")
        bob_private = 13

    print(f"Private key b = {bob_private}")
    bob_public = ecdh.generate_public_key(bob_private)
    print(f"Public key B = bP = {bob_private}P = ({bob_public.x}, {bob_public.y})")

    print("\n--- Shared Secret Computation ---")
    print("Alice computes K_AB = aB:")
    alice_shared = ecdh.compute_shared_secret(alice_private, bob_public)
    print(f"Alice's computed shared secret K_AB = ({alice_shared.x}, {alice_shared.y})")

    print("\nBob computes K_AB = bA:")
    bob_shared = ecdh.compute_shared_secret(bob_private, alice_public)
    print(f"Bob's computed shared secret K_AB = ({bob_shared.x}, {bob_shared.y})")

    if alice_shared == bob_shared:
        print("\n✓ SUCCESS: Shared secrets match!")
    else:
        print("\n✗ FAILURE: Shared secrets do not match!")


if __name__ == "__main__":
    handle_ecdh()
